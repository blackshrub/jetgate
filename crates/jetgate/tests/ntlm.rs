//! Checks applications that sign in a connection and not a request, as NTLM does. Such a connection belongs to one visitor.

mod common;

use common::*;
use std::{
    collections::HashSet,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};

/// An application that takes everything on a connection for Anna's once she has signed in there. It says whom it sees, and where.
struct Office {
    address: SocketAddr,
    /// The connections that have ended.
    ended: Arc<Mutex<Vec<usize>>>,
    /// Everything that somebody has signed in with.
    logins: Arc<Mutex<String>>,
}

impl Office {
    fn open(name: &'static str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let office = Self { address: listener.local_addr().unwrap(), ended: Arc::default(), logins: Arc::default() };
        let (ended, logins) = (office.ended.clone(), office.logins.clone());
        thread::spawn(move || {
            for (number, stream) in listener.incoming().enumerate() {
                let (ended, logins) = (ended.clone(), logins.clone());
                thread::spawn(move || {
                    serve(stream.unwrap(), &format!("{name} {number}"), &logins);
                    ended.lock().unwrap().push(number);
                });
            }
        });
        office
    }

    fn server(&self, lines: &str) -> Server {
        Server::answering(&format!("{lines}app {}", self.address), None)
    }
}

fn serve(stream: TcpStream, place: &str, logins: &Mutex<String>) {
    let mut from = BufReader::new(stream);
    let (mut user, mut is_half) = ("nobody", false);
    loop {
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            if !matches!(from.read_line(&mut head), Ok(1..)) {
                return;
            }
        }
        let head = head.to_ascii_lowercase();
        let login = head.lines().find_map(|line| line.strip_prefix("authorization: ")).unwrap_or_default();
        logins.lock().unwrap().push_str(login);
        let offer = match login {
            "ntlm gone" => return,
            "ntlm one" => {
                is_half = true;
                "NTLM two"
            }
            "ntlm three" if is_half => {
                user = "anna";
                ""
            }
            _ if head.starts_with("get /private") && user == "nobody" => "NTLM",
            _ => "",
        };
        let start = if offer.is_empty() { "200 OK".to_owned() } else { format!("401 Unauthorized\r\nWWW-Authenticate: {offer}") };
        let page = format!("{user} on {place}");
        if write!(from.get_mut(), "HTTP/1.1 {start}\r\nContent-Length: {}\r\n\r\n{page}", page.len()).is_err() {
            return;
        }
    }
}

struct Visitor {
    stream: BufReader<TcpStream>,
    /// Where a server in front says that the visitor comes from.
    from: &'static str,
    head: String,
}

impl Visitor {
    fn of(server: &Server) -> Self {
        Self { stream: BufReader::new(server.connect()), from: "192.0.2.1", head: String::new() }
    }

    fn ask(&mut self, path: &str, login: &str) -> (u16, String) {
        let login = if login.is_empty() { String::new() } else { format!("Authorization: {login}\r\n") };
        let from = self.from;
        write!(self.stream.get_mut(), "GET {path} HTTP/1.1\r\nHost: example.org\r\nX-Forwarded-For: {from}\r\n{login}\r\n").unwrap();
        self.head.clear();
        while !self.head.ends_with("\r\n\r\n") {
            assert!(self.stream.read_line(&mut self.head).unwrap() > 0, "it ended after {:?}", self.head);
        }
        let page = content(&self.head, &mut self.stream).unwrap();
        (self.head[9..12].parse().unwrap(), String::from_utf8(page).unwrap())
    }

    /// Signs in as Anna. All three steps have to come over one connection, whose place it returns.
    fn sign_in(&mut self) -> String {
        let (status, first) = self.ask("/private", "");
        let place = first.strip_prefix("nobody on ").unwrap().to_owned();
        assert_eq!(status, 401);
        assert_eq!(self.ask("/private", "NTLM one"), (401, first));
        assert_eq!(self.ask("/private", "ntlm three"), (200, format!("anna on {place}")));
        place
    }

    fn is(&mut self, who: &str) {
        let (status, page) = self.ask("/page", "");
        assert!(status == 200 && page.starts_with(who), "{status} {page} and not {who}");
    }
}

#[test]
fn a_visitor_stays_signed_in_and_nobody_else_is() {
    let office = Office::open("one");
    let server = office.server("");
    let place = thread::scope(|all| {
        for _ in 0..20 {
            let mut other = Visitor::of(&server);
            all.spawn(move || (0..50).for_each(|_| other.is("nobody on ")));
        }
        let mut anna = Visitor::of(&server);
        let place = anna.sign_in();
        (0..10).for_each(|_| anna.is(&format!("anna on {place}")));
        place
    });
    let number = place["one ".len()..].parse().unwrap();
    let has_ended = || office.ended.lock().unwrap().contains(&number);
    assert!(
        (0..200).any(|_| has_ended() || {
            thread::sleep(Duration::from_millis(50));
            false
        }),
        "it is still open"
    );
    (0..20).for_each(|_| Visitor::of(&server).is("nobody on "));
}

#[test]
fn a_sign_in_stays_on_one_server() {
    let (one, two) = (Office::open("one"), Office::open("two"));
    let group = format!("group office {{\n{}\n{}\n}}\n", one.address, two.address);
    let server = Server::with(&format!("{group}example.org {{\nlisten 127.0.0.1:0\nrules off\napp office\n}}\n"), &[]);
    for _ in 0..6 {
        let mut anna = Visitor::of(&server);
        let place = anna.sign_in();
        (0..10).for_each(|_| anna.is(&format!("anna on {place}")));
    }
    // If the connection breaks halfway, the other server does not get the rest. The visitor begins again.
    let mut anna = Visitor::of(&server);
    let (_, page) = anna.ask("/private", "NTLM one");
    assert_eq!(anna.ask("/private", "NTLM gone").0, 502);
    let other = if page.starts_with("nobody on one") { &two } else { &one };
    assert!(!other.logins.lock().unwrap().contains("gone"));
    anna.sign_in();
}

#[test]
fn ordinary_visitors_share_connections() {
    let office = Office::open("one");
    let server = office.server("");
    let places: HashSet<_> = (0..30).map(|_| Visitor::of(&server).ask("/page", "").1).collect();
    // The server has two threads, each with connections of its own.
    assert!(places.len() <= 2, "{places:?}");
}

#[test]
fn the_cache_keeps_nothing_of_it() {
    let office = Office::open("one");
    let server = office.server("header X-Cache {cache}\ncache 1m\n");
    let mut anna = Visitor::of(&server);
    let place = anna.sign_in();
    (0..10).for_each(|_| anna.is(&format!("anna on {place}")));
    let mut bob = Visitor::of(&server);
    let is_kept = |bob: &mut Visitor| {
        bob.is("nobody on ");
        bob.head.to_ascii_lowercase().contains("x-cache: hit")
    };
    assert!(
        (0..200).any(|_| is_kept(&mut bob) || {
            thread::sleep(Duration::from_millis(20));
            false
        }),
        "{}",
        bob.head
    );
    anna.is(&format!("anna on {place}"));
}

#[test]
fn a_server_in_front_may_bring_others_over_the_same_connection() {
    let office = Office::open("one");
    let group = format!("upstream office {{ server {}; keepalive 4; ntlm; }}", office.address);
    let front = "set_real_ip_from 127.0.0.1; real_ip_header X-Forwarded-For;";
    let site = format!("server {{ listen 127.0.0.1:0; server_name example.org; {front} location / {{ proxy_pass http://office; }} }}");
    let server = Server::with(&format!("events {{}}\nhttp {{\n{group}\n{site}\n}}\n"), &[]);
    let mut front = Visitor::of(&server);
    let place = front.sign_in();
    front.from = "192.0.2.2";
    front.is("nobody on ");
    front.from = "192.0.2.1";
    front.is(&format!("anna on {place}"));
}

#[test]
fn over_http2_the_browser_is_sent_back() {
    let office = Office::open("one");
    let server = office.server("");
    let mut stream = server.connect();
    let fields = b"\x82\x86\x04\x08/private\x41\x0bexample.org";
    stream.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0").unwrap();
    stream.write_all(&[&[0, 0, fields.len() as u8, 1, 5, 0, 0, 0, 1], &fields[..]].concat()).unwrap();
    loop {
        let mut head = [0; 9];
        stream.read_exact(&mut head).unwrap();
        let mut rest = vec![0; usize::from(head[1]) << 8 | usize::from(head[2])];
        stream.read_exact(&mut rest).unwrap();
        assert_ne!(head[3], 1, "an answer came");
        if head[3] == 3 {
            // HTTP_1_1_REQUIRED
            assert_eq!((head[8], &rest[..]), (1, &[0, 0, 0, 13][..]));
            break;
        }
    }
}
