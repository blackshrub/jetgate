//! Checks the way to applications that speak uwsgi or SCGI.
mod common;

use common::*;
use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{Arc, Mutex},
    thread,
};

const PROTOCOLS: [&str; 2] = ["uwsgi", "scgi"];

/// What an application was told, and the body it got.
#[derive(Clone, Default)]
struct Told {
    params: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Told {
    /// The param of this name, of which there may be only one.
    #[track_caller]
    fn get(&self, name: &str) -> &str {
        let mut all = self.params.iter().filter(|(own, _)| own == name);
        let first = all.next().map_or("-", |(_, value)| value);
        assert!(all.next().is_none(), "{name} is there twice");
        first
    }
}

/// An application that answers with what a test wants, and ends the connection.
struct Program {
    address: SocketAddr,
    told: Arc<Mutex<Vec<Told>>>,
}

impl Program {
    fn start(protocol: &'static str, answer: impl Fn(&Told) -> Vec<u8> + Send + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let program = Self { address: listener.local_addr().unwrap(), told: Arc::default() };
        let told = program.told.clone();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let Ok(asked) = read(protocol, &mut stream) else { continue };
                let text = answer(&asked);
                told.lock().unwrap().push(asked);
                let _ = stream.write_all(&text);
            }
        });
        program
    }

    fn last(&self) -> Told {
        self.told.lock().unwrap().last().expect("somebody has asked").clone()
    }

    fn count(&self) -> usize {
        self.told.lock().unwrap().len()
    }
}

/// Reads a request as its protocol has it: the params, and a body of the length that they say.
fn read(protocol: &str, stream: &mut TcpStream) -> io::Result<Told> {
    let mut told = Told::default();
    if protocol == "uwsgi" {
        let mut head = [0; 4];
        stream.read_exact(&mut head)?;
        assert_eq!((head[0], head[3]), (0, 0), "the kind of the request");
        let mut block = vec![0; usize::from(u16::from_le_bytes([head[1], head[2]]))];
        stream.read_exact(&mut block)?;
        let mut rest = &block[..];
        while !rest.is_empty() {
            let mut next = || {
                let (length, more) = rest.split_first_chunk::<2>().unwrap();
                let (text, more) = more.split_at(usize::from(u16::from_le_bytes(*length)));
                rest = more;
                String::from_utf8(text.to_vec()).unwrap()
            };
            told.params.push((next(), next()));
        }
    } else {
        let mut length = 0;
        loop {
            let mut sign = [0];
            stream.read_exact(&mut sign)?;
            match sign[0] {
                b':' => break,
                digit => length = length * 10 + usize::from(digit - b'0'),
            }
        }
        let mut block = vec![0; length + 1];
        stream.read_exact(&mut block)?;
        assert_eq!(block.pop(), Some(b','), "the end of the params");
        let block = String::from_utf8(block).unwrap();
        let mut texts = block.split_terminator('\0').map(str::to_owned);
        while let (Some(name), Some(value)) = (texts.next(), texts.next()) {
            told.params.push((name, value));
        }
        assert_eq!(told.params[0].0, "CONTENT_LENGTH", "it has to be the first");
        assert_eq!(told.get("SCGI"), "1");
    }
    told.body = vec![0; told.get("CONTENT_LENGTH").parse().unwrap()];
    stream.read_exact(&mut told.body)?;
    stream.set_nonblocking(true)?;
    assert!(stream.peek(&mut [0]).is_err(), "more has come than the body");
    stream.set_nonblocking(false)?;
    Ok(told)
}

fn page(text: &str) -> Vec<u8> {
    format!("Status: 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{text}", text.len()).into()
}

fn site(program: &Program, protocol: &str, block: &str) -> Server {
    let strangers = "localhost 127.0.0.1 {\nlisten 127.0.0.1:0\nrules off\nrespond 404\n}";
    let own = format!("listen 127.0.0.1:0\nrules off\n{protocol} {}{block}", program.address);
    Server::with(&format!("example.org {{\n{own}\n}}\n{strangers}\n"), &[])
}

#[test]
fn a_param_takes_the_place_of_a_configured_header() {
    for protocol in PROTOCOLS {
        let program = Program::start(protocol, |_| page("ok"));
        let server = site(
            &program,
            protocol,
            " { param HTTP_X_COLOR green; param HTTP_X_SIZE large; param HTTP_X_OTHER {query} if-not-empty }\n\
            app-header X-Color blue\napp-header X-Size {host}\napp-header X-Other extra\napp-header X-Style solid",
        );
        has(&ask(&server, "/shop", "X-Color: white\r\nX-Size: small\r\n"), &["HTTP/1.1 200 "]);
        let told = program.last();
        assert_eq!(told.get("HTTP_X_COLOR"), "green");
        assert_eq!(told.get("HTTP_X_SIZE"), "large");
        assert_eq!(told.get("HTTP_X_OTHER"), "-");
        assert_eq!(told.get("HTTP_X_STYLE"), "solid");
    }
}

#[test]
fn an_application_is_told_what_it_needs() {
    for protocol in PROTOCOLS {
        let program = Program::start(protocol, |told| page(told.get("REQUEST_METHOD")));
        let server = site(&program, protocol, " { param APP_ENV production; param GATEWAY_INTERFACE own }");
        let more = "Cookie: a=b\r\nX-Some-Thing: 1\r\nProxy: evil.example:1\r\nX_Under: 2\r\n";
        has(&ask(&server, "/shop/a%20b?c=1&d=2", more), &["HTTP/1.1 200 ", "\r\n\r\nGET"]);
        let told = program.last();
        for (name, value) in [
            ("REQUEST_METHOD", "GET"),
            ("REQUEST_URI", "/shop/a%20b?c=1&d=2"),
            ("PATH_INFO", "/shop/a b"),
            ("SCRIPT_NAME", ""),
            ("SCRIPT_FILENAME", "-"),
            ("QUERY_STRING", "c=1&d=2"),
            ("CONTENT_LENGTH", "0"),
            ("SERVER_NAME", "example.org"),
            ("SERVER_PROTOCOL", "HTTP/1.1"),
            ("REMOTE_ADDR", "127.0.0.1"),
            ("HTTPS", "-"),
            ("HTTP_HOST", "example.org"),
            ("HTTP_COOKIE", "a=b"),
            ("HTTP_X_SOME_THING", "1"),
            ("HTTP_X_UNDER", "-"),
            ("HTTP_PROXY", "-"),
            ("APP_ENV", "production"),
            ("GATEWAY_INTERFACE", "own"),
        ] {
            assert_eq!(told.get(name), value, "{protocol}: {name}");
        }

        // An application that begins below a path.
        let server = site(&program, protocol, " { split \"^(/shop)(/.*)$\" }");
        assert_eq!(server.get("/shop/a").0, 200, "{protocol}");
        let told = program.last();
        assert_eq!((told.get("SCRIPT_NAME"), told.get("PATH_INFO")), ("/shop", "/a"), "{protocol}");
    }
}

#[test]
fn a_body_comes_as_it_is() {
    for protocol in PROTOCOLS {
        let program = Program::start(protocol, |told| page(&format!("{} {}", told.get("REQUEST_METHOD"), told.body.len())));
        let server = site(&program, protocol, "");
        for size in [0, 5, 70_000, 300_000] {
            let body = body(size);
            for (more, sent) in
                [(format!("Content-Length: {size}\r\n"), body.clone()), ("Transfer-Encoding: chunked\r\n".to_owned(), chunked(&body, 9000))]
            {
                let mut stream = server.connect();
                let head = format!("POST /up HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n{more}\r\n");
                stream.write_all(head.as_bytes()).unwrap();
                stream.write_all(&sent).unwrap();
                let mut answer = Vec::new();
                stream.read_to_end(&mut answer).unwrap();
                assert_eq!(parts(&answer), (200, format!("POST {size}").into_bytes()), "{protocol}: {more}");
                let told = program.last();
                assert_eq!(told.get("CONTENT_LENGTH"), size.to_string(), "{protocol}: {more}");
                assert!(told.body == body, "{protocol}: {more}");
            }
        }
    }
}

#[test]
fn answers_come_as_they_should() {
    let large = body(500_000);
    for protocol in PROTOCOLS {
        let all = large.clone();
        let program = Program::start(protocol, move |told| {
            let text = match told.get("PATH_INFO") {
                "/cgi" => "Status: 404 Not Found\r\nContent-Length: 4\r\n\r\ngone",
                "/http" => "HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\n\r\ngone",
                "/old" => "HTTP/1.0 201 Created\r\nContent-Length: 4\r\n\r\nmade and more",
                "/open" => "Content-Type: text/plain\r\n\r\nuntil the end",
                "/large" => return [&b"Content-Type: a/b\r\n\r\n"[..], &all[..]].concat(),
                "/broken" => "Content-Length: 40\r\n\r\ntoo short",
                "/half" => "Status: 200 OK\r\nContent-Ty",
                "/noise" => "this is no head\r\n\r\n",
                _ => "",
            };
            text.into()
        });
        let server = site(&program, protocol, "");
        for (path, status, text) in [("/cgi", 404, "gone"), ("/http", 404, "gone"), ("/old", 201, "made"), ("/open", 200, "until the end")]
        {
            assert_eq!(server.get(path), (status, text.as_bytes().to_vec()), "{protocol} {path}");
        }
        assert!(server.get("/large") == (200, large.clone()), "{protocol}");

        let answer = server.send("HEAD /cgi HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n\r\n");
        let answer = String::from_utf8_lossy(&answer).to_lowercase();
        has(&answer, &["http/1.1 404 ", "\r\ncontent-length: 4\r\n"]);
        assert!(answer.ends_with("\r\n\r\n"), "{protocol}: {answer}");
        assert_eq!(program.last().get("REQUEST_METHOD"), "HEAD", "{protocol}");

        // What has broken off never looks like a whole answer, and the connection of the visitor ends.
        let mut stream = server.connect();
        stream.write_all(request("/broken", "").as_bytes()).unwrap();
        let mut answer = Vec::new();
        let _ = stream.read_to_end(&mut answer);
        let answer = String::from_utf8_lossy(&answer).to_lowercase();
        let is_short = answer.contains("\r\ncontent-length: 40\r\n") && answer.ends_with("\r\n\r\ntoo short");
        assert!(is_short || answer.starts_with("http/1.1 502 "), "{protocol}: {answer}");
        for path in ["/half", "/noise", "/nothing"] {
            assert_eq!(server.get(path).0, 502, "{protocol} {path}");
        }
    }
}

#[test]
fn what_a_protocol_cannot_say_is_refused() {
    let copies: Vec<_> = (0..20).map(|n| format!("param COPY_{n} {{uri}}")).collect();
    let long = format!("/{}", "a".repeat(6000));
    let start = |protocol| {
        let program = Program::start(protocol, |told| page(&told.get("COPY_19").len().to_string()));
        let server = site(&program, protocol, &format!(" {{ {} }}", copies.join("; ")));
        assert_eq!(server.get("/short"), (200, b"6".to_vec()), "{protocol}");
        (program, server)
    };
    // All params together have room for 65,535 bytes.
    let (program, server) = start("uwsgi");
    assert_eq!((server.get(&long).0, program.count()), (431, 1));
    // They have no limit here, but a zero would end a value.
    let (program, server) = start("scgi");
    assert_eq!(server.get(&long), (200, b"6001".to_vec()));
    assert_eq!((server.get("/a%00b").0, program.count()), (400, 2));
}
