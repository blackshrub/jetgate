//! Checks how an application is contacted: from which address of this machine, and what it hears before the first request.
mod common;

use common::{authority::*, calls::*, *};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::Path,
    process::{self, Command, Stdio},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

/// An application that says how each request has reached it: from which address, what came before it, how many connections were there
/// earlier, and how many requests on this one.
struct Door {
    address: SocketAddr,
    /// The same, each with the first line of the request.
    seen: Arc<Mutex<Vec<String>>>,
}

fn door() -> Door {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let door = Door { address: listener.local_addr().unwrap(), seen: Arc::default() };
    let seen = door.seen.clone();
    thread::spawn(move || {
        for (number, stream) in listener.incoming().enumerate() {
            let seen = seen.clone();
            thread::spawn(move || serve(stream.unwrap(), number, &seen));
        }
    });
    door
}

/// What the PROXY protocol says at the start of a connection.
fn told(from: &mut impl BufRead) -> String {
    const SIGN: &[u8] = b"\r\n\r\n\0\r\nQUIT\n";
    match from.fill_buf().unwrap_or_default() {
        [b'P', b'R', ..] => {
            let mut line = String::new();
            from.read_line(&mut line).unwrap();
            line.trim_end().to_owned()
        }
        [b'\r', ..] => {
            let mut head = [0; 16];
            from.read_exact(&mut head).unwrap();
            assert_eq!(&head[..12], SIGN);
            let mut rest = vec![0; usize::from(u16::from_be_bytes([head[14], head[15]]))];
            from.read_exact(&mut rest).unwrap();
            let port = |at: usize| rest.get(at..at + 2).map(|port| u16::from_be_bytes([port[0], port[1]]));
            match port(8) {
                Some(from) => format!("{:x} {:x} {:?} {from}", head[12], head[13], &rest[..4]),
                None => format!("{:x} {:x}", head[12], head[13]),
            }
        }
        _ => "nothing".to_owned(),
    }
}

fn serve(mut stream: TcpStream, number: usize, seen: &Mutex<Vec<String>>) {
    let peer = stream.peer_addr().unwrap().ip();
    let mut from = BufReader::new(stream.try_clone().unwrap());
    let told = told(&mut from);
    for request in 0.. {
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            if read_line(&mut from, &mut head) == 0 {
                return;
            }
        }
        let Ok(body) = content(&head, &mut from) else { return };
        let mut said = format!("{peer}, {told}, {number}, {request}");
        if !body.is_empty() {
            said += &format!(", {} bytes", body.len());
        }
        seen.lock().unwrap().push(format!("{} {said}", head.lines().next().unwrap()));
        if write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{said}", said.len()).is_err() {
            return;
        }
    }
}

/// A visitor who stays on one connection.
struct Visitor(BufReader<TcpStream>);

impl Visitor {
    fn new(server: &Server) -> Self {
        Self(BufReader::new(server.connect()))
    }

    fn port(&self) -> u16 {
        self.0.get_ref().local_addr().unwrap().port()
    }

    fn ask(&mut self, target: &str) -> String {
        self.send(&request(target, ""))
    }

    fn send(&mut self, request: &str) -> String {
        self.0.get_mut().write_all(request.as_bytes()).unwrap();
        let (status, body) = next_answer(&mut self.0);
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
        String::from_utf8(body).unwrap()
    }
}

#[test]
fn connections_come_from_the_chosen_address() {
    let door = door();
    let lines = "app-from 127.0.0.9\n/any/* { app-from off }\n/asked/* { app-from {query.from} }\n/away/* { app-from 192.0.2.1 }";
    let six = "/six/* { app http://[::1]:9 }";
    let server = Server::answering(&format!("app http://{}\n{lines}\n{six}", door.address), None);
    let mut visitor = Visitor::new(&server);
    let mut says = |target: &str| visitor.ask(target);
    assert_eq!(says("/"), "127.0.0.9, nothing, 0, 0");
    assert_eq!(says("/"), "127.0.0.9, nothing, 0, 1");
    // A connection that came from another address does not do.
    assert_eq!(says("/any/"), "127.0.0.1, nothing, 1, 0");
    assert_eq!(says("/asked/?from=127.0.0.3"), "127.0.0.3, nothing, 2, 0");
    assert_eq!(says("/asked/?from=127.0.0.9"), "127.0.0.9, nothing, 0, 2");
    assert_eq!(says("/asked/?from=127.0.0.3"), "127.0.0.3, nothing, 2, 1");
    // What is no address chooses none.
    assert_eq!(says("/asked/?from=shop"), "127.0.0.1, nothing, 1, 1");
    assert_eq!(says("/asked/"), "127.0.0.1, nothing, 1, 2");
    assert!(ask(&server, "/away/", "").starts_with("HTTP/1.1 502 "));
    server.logged("this machine does not have the address 192.0.2.1");
    assert!(ask(&server, "/six/", "").starts_with("HTTP/1.1 502 "));
    server.logged("it has an IPv6 address, and \"app-from\" names an IPv4 address");
}

/// Each request has a connection of its own then, because the next one may come from somebody else.
#[test]
fn an_application_hears_who_comes() {
    let door = door();
    // Nobody listens on port 9.
    let app = format!("app http://127.0.0.1:9, http://{}", door.address);
    let server = Server::answering(&format!("{app}\napp-proxy v1\n/two/* {{ app-proxy v2 }}\n/off/* {{ app-proxy off }}"), None);
    let mut visitor = Visitor::new(&server);
    let (from, to) = (visitor.port(), server.address.port());
    let first = format!("PROXY TCP4 127.0.0.1 127.0.0.1 {from} {to}");
    assert_eq!(visitor.ask("/"), format!("127.0.0.1, {first}, 0, 0"));
    assert_eq!(visitor.ask("/"), format!("127.0.0.1, {first}, 1, 0"));
    let body = "a".repeat(100_000);
    let post = format!("POST / HTTP/1.1\r\nHost: example.org\r\nContent-Length: {}\r\n\r\n{body}", body.len());
    assert_eq!(visitor.send(&post), format!("127.0.0.1, {first}, 2, 0, 100000 bytes"));
    assert_eq!(visitor.ask("/two/"), format!("127.0.0.1, 21 11 [127, 0, 0, 1] {from}, 3, 0"));
    assert_eq!(visitor.ask("/off/"), "127.0.0.1, nothing, 4, 0");
    assert_eq!(visitor.ask("/off/"), "127.0.0.1, nothing, 4, 1");
    // Another visitor.
    let mut visitor = Visitor::new(&server);
    let first = format!("PROXY TCP4 127.0.0.1 127.0.0.1 {} {to}", visitor.port());
    assert_eq!(visitor.ask("/"), format!("127.0.0.1, {first}, 5, 0"));
}

/// A server behind this one, which believes what the PROXY protocol says.
fn behind(lines: &str) -> Server {
    let (chain, key) = signed_again("example.org");
    let head = "example.org {\nlisten 127.0.0.1:0 tls proxy\nrules off\ncertificate chain.pem key.pem\n";
    Server::with(&format!("{head}{lines}\n}}\n"), &[("chain.pem", &chain), ("key.pem", &key)])
}

#[test]
fn it_hears_that_before_tls_begins() {
    let behind = behind("respond 200 \"{client}:{client.port} {front.address}:{front.port}\"");
    let lines = format!("app https://{}\napp-certificate any\napp-proxy v2", behind.address);
    let server = Server::answering(&lines, None);
    for _ in 0..3 {
        let mut visitor = Visitor::new(&server);
        let wanted = format!("127.0.0.1:{} {}", visitor.port(), server.address);
        assert_eq!([visitor.ask("/"), visitor.ask("/")], [&*wanted, &*wanted]);
    }
}

/// All calls of a visitor share one connection, and nobody else's go there.
#[test]
fn calls_have_a_connection_for_each_visitor() {
    let calls = Calls::start();
    let behind = behind(&format!("app grpc://{}\napp-header X-Client {{client}}:{{client.port}}", calls.address));
    let lines = format!("app grpcs://{}\napp-certificate any\napp-proxy v2", behind.address);
    let server = Server::answering(&lines, None);
    let mut callers = [Caller::new(&server), Caller::new(&server)];
    for _ in 0..3 {
        for caller in &mut callers {
            let said = caller.ask("/one", b"hello");
            assert!(said.status == 200 && said.fields.contains("grpc-status: 0\n"), "{said:?}");
        }
    }
    for caller in &callers {
        assert_eq!(calls.count(&format!("x-client: {}\n", caller.address())), 3);
    }
}

#[test]
fn a_check_says_that_nobody_is_behind_it() {
    for (version, told) in [("v1", "PROXY UNKNOWN"), ("v2", "20 0"), ("off", "nothing")] {
        let door = door();
        let group = format!("group shop {{\n{}\ncheck /health every 50ms\n}}\n", door.address);
        let site = format!("example.org {{\nlisten 127.0.0.1:0\nrules off\napp shop\napp-proxy {version}\napp-from 127.0.0.7\n}}\n");
        let _server = Server::with(&format!("{group}{site}"), &[]);
        let wanted = format!("GET /health HTTP/1.1 127.0.0.7, {told}, ");
        let start = Instant::now();
        while !door.seen.lock().unwrap().iter().any(|line| line.starts_with(&wanted)) {
            assert!(start.elapsed() < Duration::from_secs(20), "{wanted:?} does not come: {:?}", door.seen.lock().unwrap());
            thread::sleep(Duration::from_millis(5));
        }
        assert!(door.seen.lock().unwrap().iter().all(|line| line.starts_with(&wanted)));
    }
}

/// In a network of its own, whose DNS never answers. Without the rights for that, nothing is tested.
#[test]
fn a_name_that_is_looked_up_for_one_visitor_holds_nobody_else_up() {
    let has_rights = |flags: &&str| Command::new("unshare").args([flags, "true"]).stderr(Stdio::null()).status().is_ok_and(|s| s.success());
    let Some(flags) = ["-nm", "-rnm"].into_iter().find(has_rights) else { return };
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("names-{}", process::id()));
    fs::create_dir_all(&folder).unwrap();
    fs::write(folder.join("resolv.conf"), "nameserver 10.9.9.9\n").unwrap();
    let sites =
        "http://*.example.com:8080 {\n rules off\n app {host}:9002\n}\nhttp://quick.test:8080 {\n rules off\n respond 200 \"at once\"\n}\n";
    fs::write(folder.join("jetgate.conf"), format!("workers 1\n{sites}")).unwrap();
    let script = "ip link set lo up && ip route add 10.9.9.9 dev lo && mount --bind \"$2/resolv.conf\" /etc/resolv.conf || exit 9
        \"$1\" \"$2\" 2> \"$2/log\" & server=$!
        ask() { curl -s -m \"$1\" -H \"Host: $2\" http://127.0.0.1:8080/; }
        for n in $(seq 600); do ask 1 quick.test > /dev/null && break; sleep 0.05; done
        for n in 1 2 3; do ask 20 \"slow$n.example.com\" > /dev/null & done
        sleep 0.5; ask 2 quick.test; echo \" $?\"
        kill -9 $server";
    let mut command = Command::new("unshare");
    command.args([flags, "bash", "-c", script, "bash", env!("CARGO_BIN_EXE_jetgate")]).arg(&folder);
    let output = command.env("JETGATE_STATE", folder.join("state")).output().unwrap();
    let log = fs::read_to_string(folder.join("log")).unwrap_or_default();
    fs::remove_dir_all(&folder).unwrap();
    assert_eq!(String::from_utf8_lossy(&output.stdout), "at once 0\n", "{} {log}", String::from_utf8_lossy(&output.stderr));
}
