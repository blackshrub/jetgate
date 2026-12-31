//! Checks the way to pages that an application has put into memcached.
mod common;

use common::*;
use std::{
    collections::HashMap,
    io::{BufRead, BufReader, Read, Write},
    mem,
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};

const WHOLE: usize = 1 << 20;

/// A small memcached. It has a map of answers, and knows what it was asked on which connection.
struct Memcached {
    address: SocketAddr,
    asked: Arc<Mutex<Vec<(usize, String)>>>,
}

impl Memcached {
    /// Its answers leave in pieces of this size. In place of an empty one it closes the connection.
    fn start(answers: HashMap<String, Vec<u8>>, size: usize) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (answers, asked) = (Arc::new(answers), Arc::new(Mutex::new(Vec::new())));
        let log = asked.clone();
        thread::spawn(move || {
            for (number, stream) in listener.incoming().flatten().enumerate() {
                let (answers, log) = (answers.clone(), log.clone());
                thread::spawn(move || serve(&stream, &answers, size, |line| log.lock().unwrap().push((number, line))));
            }
        });
        Self { address, asked }
    }

    /// What it was asked since the last time.
    fn asked(&self) -> Vec<(usize, String)> {
        mem::take(&mut self.asked.lock().unwrap())
    }
}

fn serve(mut stream: &TcpStream, answers: &HashMap<String, Vec<u8>>, size: usize, log: impl Fn(String)) {
    stream.set_nodelay(true).unwrap();
    let (mut lines, mut line) = (BufReader::new(stream), String::new());
    while lines.read_line(&mut line).is_ok_and(|length| length > 0) {
        let line = mem::take(&mut line);
        let answer = line.strip_prefix("get ").and_then(|key| answers.get(key.trim_end())).map_or(&b"END\r\n"[..], Vec::as_slice);
        log(line);
        if answer.is_empty() || !answer.chunks(size).all(|piece| stream.write_all(piece).is_ok()) {
            return;
        }
    }
}

fn page(key: &str, flags: u32, text: &str) -> (String, Vec<u8>) {
    (key.to_owned(), format!("VALUE {key} {flags} {}\r\n{text}\r\nEND\r\n", text.len()).into_bytes())
}

/// An application that says what it was asked for.
fn shop() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            thread::spawn(move || {
                let mut lines = BufReader::new(stream.try_clone().unwrap()).lines().map_while(Result::ok);
                let Some(first) = lines.next() else { return };
                lines.take_while(|line| !line.is_empty()).for_each(drop);
                let _ = write!(stream, "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\nshop {first}", first.len() + 5);
            });
        }
    });
    address
}

struct Client(BufReader<TcpStream>);

impl Client {
    /// Returns the head of the answer in small letters, and its body.
    fn ask(&mut self, method: &str, path: &str) -> (String, Vec<u8>) {
        let packs = if path.contains("packed") { "accept-encoding: gzip\r\n" } else { "" };
        let length = if method == "POST" { "content-length: 0\r\n" } else { "" };
        let text = format!("{method} {path} HTTP/1.1\r\nhost: example.org\r\n{packs}{length}\r\n");
        self.0.get_mut().write_all(text.as_bytes()).unwrap();
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            assert!(self.0.read_line(&mut head).unwrap() > 0, "{method} {path}: {head}");
        }
        let head = head.to_ascii_lowercase();
        let length = head.split("\r\ncontent-length: ").nth(1).and_then(|rest| rest.split("\r\n").next()?.parse().ok());
        let mut body = vec![0; length.filter(|_| method != "HEAD").unwrap_or(0)];
        self.0.read_exact(&mut body).unwrap();
        (head, body)
    }
}

/// A site with pages from this memcached, and a connection to it.
fn site(memcached: &Memcached) -> (Server, Client) {
    let (address, shop) = (memcached.address, shop());
    let own = format!(
        "listen 127.0.0.1:0\nrules off\n\
         /page/* {{\nmemcached {address} page:{{uri}} gzip 2\nerrors 404 502 504 as page @shop\n}}\n\
         /path/* memcached {address} {{path}}\n/plain/* memcached {address}\n@shop app {shop}"
    );
    let strangers = "localhost 127.0.0.1 {\nlisten 127.0.0.1:0\nrules off\nrespond 404\n}";
    let server = Server::with(&format!("example.org {{\n{own}\n}}\n{strangers}\n"), &[]);
    let stream = TcpStream::connect(server.address).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    (server, Client(BufReader::new(stream)))
}

#[test]
fn pages_come_from_memcached_and_the_rest_from_the_application() {
    for size in [1, WHOLE] {
        let large = "0123456789".repeat(if size == WHOLE { 100_000 } else { 100 });
        let pages = [
            page("page:/page/a.html?b=1", 0, "hello"),
            page("page:/page/packed.html", 3, "packed"),
            page("page:/page/empty.html", 0, ""),
            page("page:/page/large.jpg", 1, &large),
        ];
        let memcached = Memcached::start(pages.into(), size);
        let (_server, mut client) = site(&memcached);
        let (head, body) = client.ask("GET", "/page/a.html?b=1");
        assert!(head.starts_with("http/1.1 200 ") && head.contains("\r\ncontent-type: text/html"), "{head}");
        assert!(!head.contains("content-encoding") && body == b"hello", "{head}");
        let (head, body) = client.ask("GET", "/page/packed.html");
        assert!(head.contains("\r\ncontent-encoding: gzip\r\n") && body == b"packed", "{head}");
        let (head, body) = client.ask("GET", "/page/none.html");
        assert!(head.starts_with("http/1.1 200 ") && body.starts_with(b"shop GET /page/none.html "), "{head}");
        let (head, body) = client.ask("GET", "/page/empty.html");
        assert!(head.starts_with("http/1.1 200 ") && body.is_empty(), "{head}");
        let (head, _) = client.ask("HEAD", "/page/a.html?b=1");
        assert!(head.starts_with("http/1.1 200 ") && head.contains("\r\ncontent-length: 5\r\n"), "{head}");
        assert_eq!(client.ask("GET", "/page/a.html?b=1").1, b"hello");
        let asked = memcached.asked();
        // In small pieces, the end of an answer may come after the next question.
        assert!(asked.len() == 6 && (size < WHOLE || asked.iter().all(|(number, _)| *number == asked[0].0)), "{asked:?}");
        let (head, body) = client.ask("GET", "/page/large.jpg");
        assert!(!head.contains("content-encoding") && body == large.as_bytes(), "{head}");
    }
}

#[test]
fn a_broken_answer_leads_to_the_application() {
    let long = "VALUE page:/page/long 0 1073741825\r\nab";
    let broken = [("error", "ERROR\r\n"), ("other", "VALUE page:/page/a 0 2\r\nab\r\nEND\r\n"), ("long", long), ("closed", "")];
    let mut answers: HashMap<_, _> = broken.iter().map(|(name, text)| (format!("page:/page/{name}"), text.as_bytes().to_vec())).collect();
    answers.insert("page:/page/tail".to_owned(), b"VALUE page:/page/tail 0 2\r\nab\r\nVALUE".to_vec());
    answers.insert("/plain/error".to_owned(), b"SERVER_ERROR out of memory\r\n".to_vec());
    let memcached = Memcached::start(answers, WHOLE);
    let (_server, mut client) = site(&memcached);
    // The page is whole, but what follows it is not what should. So its connection is not used again.
    for _ in 0..2 {
        assert_eq!(client.ask("GET", "/page/tail").1, b"ab");
    }
    let asked = memcached.asked();
    assert!(asked.len() == 2 && asked[0].0 != asked[1].0, "{asked:?}");
    let (head, _) = client.ask("GET", "/plain/error");
    assert!(head.starts_with("http/1.1 502 "), "{head}");
    for (name, _) in broken {
        // On one site, so many of them could look as if memcached had failed.
        let (_server, mut client) = site(&memcached);
        let (head, body) = client.ask("GET", &format!("/page/{name}"));
        assert!(body.starts_with(format!("shop GET /page/{name} ").as_bytes()), "{name}: {head}");
        assert!(head.starts_with("http/1.1 200 "), "{name}: {head}");
    }
}

/// Several of them do not have the same pages.
#[test]
fn the_next_one_of_a_group_is_asked_for_a_page_that_is_missing() {
    let (empty, full) = (Memcached::start(HashMap::new(), WHOLE), Memcached::start([page("/a", 0, "hello")].into(), WHOLE));
    let config = format!(
        "group pages {{\n{}\n{} backup\n}}\nexample.org {{\nlisten 127.0.0.1:0\nrules off\nmemcached pages\nretry failure timeout 404\n}}",
        empty.address, full.address
    );
    let server = Server::with(&config, &[]);
    let mut client = Client(BufReader::new(TcpStream::connect(server.address).unwrap()));
    for _ in 0..2 {
        assert_eq!(client.ask("GET", "/a").1, b"hello");
    }
    assert_eq!((empty.asked().len(), full.asked().len()), (2, 2));
    let (head, _) = client.ask("GET", "/b");
    assert!(head.starts_with("http/1.1 404 "), "{head}");
}

#[test]
fn only_get_and_head_fetch_values() {
    let memcached = Memcached::start([page("/plain/a.txt", 0, "plain")].into(), WHOLE);
    let (_server, mut client) = site(&memcached);
    for method in ["OPTIONS", "POST"] {
        let (head, _) = client.ask(method, "/plain/a.txt");
        assert!(head.starts_with("http/1.1 405 "), "{method}: {head}");
        assert!(memcached.asked().is_empty());
    }
    let (head, body) = client.ask("HEAD", "/plain/a.txt");
    assert!(head.starts_with("http/1.1 200 ") && head.contains("\r\ncontent-length: 5\r\n") && body.is_empty(), "{head}");
    assert_eq!(client.ask("GET", "/plain/a.txt").1, b"plain");
}

#[test]
fn a_key_cannot_carry_a_second_command() {
    let memcached = Memcached::start([page("/path/a%20b", 0, "with a space"), page("/plain/a.txt", 0, "plain")].into(), WHOLE);
    let (_server, mut client) = site(&memcached);
    assert_eq!(client.ask("GET", "/path/a%20b").1, b"with a space");
    assert_eq!(client.ask("GET", "/plain/a.txt").1, b"plain");
    let (head, _) = client.ask("GET", &format!("/plain/{}", "a".repeat(250)));
    assert!(head.starts_with("http/1.1 404 "), "{head}");
    let (head, _) = client.ask("POST", "/plain/a.txt");
    assert!(head.starts_with("http/1.1 405 "), "{head}");
    client.ask("GET", "/path/a%0D%0Aflush_all");
    let asked = memcached.asked();
    assert!(asked.iter().all(|(_, line)| line.starts_with("get /") && line.len() < 100), "{asked:?}");
}
