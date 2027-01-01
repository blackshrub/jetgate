//! The firewall lets everything through that browsers, applications, tools and devices of today send, and refuses attacks in the same forms.
//!
//! The requests are in the files of the folder `traffic`: a name after `###`, the first line, the header fields, an empty line and the body.
//! A body that starts with `hex` is written in digits.
mod common;
use common::{Random, Server, chunked, content, packed, parts, read_line};
use std::{
    fmt::Write as _,
    io::{BufReader, Write},
    iter,
    net::{SocketAddr, TcpListener},
    thread,
};

const USUAL: [(&str, &str); 3] = [("Host", "app.example.com"), ("User-Agent", "Mozilla/5.0"), ("Accept", "*/*")];
const JSON: &str = "Content-Type: application/json";

struct Sent {
    name: String,
    first: String,
    fields: Vec<String>,
    body: Vec<u8>,
}

impl Sent {
    fn new(name: &str, first: &str, fields: &[&str], body: impl Into<Vec<u8>>) -> Self {
        Self { name: name.into(), first: first.into(), fields: fields.iter().map(|&field| field.into()).collect(), body: body.into() }
    }

    fn has(&self, name: &str) -> bool {
        self.fields.iter().any(|field| field.split(':').next().unwrap().eq_ignore_ascii_case(name))
    }

    fn bytes(&self) -> Vec<u8> {
        let mut head = format!("{} HTTP/1.1\r\n", self.first);
        for (name, value) in USUAL.iter().filter(|(name, _)| !self.has(name)) {
            write!(head, "{name}: {value}\r\n").unwrap();
        }
        self.fields.iter().for_each(|field| head += &format!("{field}\r\n"));
        let is_chunked = self.has("Transfer-Encoding");
        if !is_chunked && (!self.body.is_empty() || ["POST ", "PUT ", "PATCH "].iter().any(|method| self.first.starts_with(method))) {
            write!(head, "Content-Length: {}\r\n", self.body.len()).unwrap();
        }
        let body = if is_chunked { chunked(&self.body, 1000) } else { self.body.clone() };
        [head.as_bytes(), b"\r\n", &body].concat()
    }
}

fn read(file: &str) -> Vec<Sent> {
    let requests = file.split("### ").skip(1).map(|text| {
        let (name, rest) = text.split_once('\n').unwrap();
        let (head, body) = rest.split_once("\n\n").unwrap_or((rest, ""));
        let mut lines = head.lines();
        let first = lines.next().unwrap();
        let fields: Vec<_> = lines.collect();
        let body = body.trim_end_matches('\n');
        let body = match body.strip_prefix("hex ") {
            Some(digits) => (0..digits.len()).step_by(2).map(|at| u8::from_str_radix(&digits[at..at + 2], 16).unwrap()).collect(),
            None if fields.iter().any(|field| field.contains("multipart/")) => body.replace('\n', "\r\n").into_bytes(),
            None => body.as_bytes().to_vec(),
        };
        Sent::new(name, first, &fields, body)
    });
    requests.collect()
}

/// An application that takes every request and answers with the body it got.
fn application() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                loop {
                    let mut head = String::new();
                    while !head.ends_with("\r\n\r\n") {
                        if read_line(&mut reader, &mut head) == 0 {
                            return;
                        }
                    }
                    let Ok(body) = content(&head, &mut reader) else { return };
                    let answer = format!("HTTP/1.1 200 Fine\r\nContent-Length: {}\r\n\r\n", body.len());
                    let body = if head.starts_with("HEAD ") { &[][..] } else { &body };
                    if stream.write_all(answer.as_bytes()).and_then(|()| stream.write_all(body)).is_err() {
                        return;
                    }
                }
            });
        }
    });
    address
}

/// Sends all of them to the engine and to the OWASP rules, and says what comes back in place of what should. An honest request has to arrive with the body
/// that was sent.
fn check(requests: &[Sent], is_honest: bool) {
    check_with("", requests, is_honest);
    check_with("rules owasp", requests, is_honest);
}

/// The same, with a line of its own in the site.
fn check_with(line: &str, requests: &[Sent], is_honest: bool) {
    let server = Server::with(&format!("http://:0 {{\n{line}\napp {}\n}}\n", application()), &[]);
    let mut wrong = String::new();
    for sent in requests {
        let mut stream = server.connect();
        // A server that refuses a long body does not read it to its end.
        let _ = stream.write_all(&sent.bytes());
        let (status, body) = next(&mut BufReader::new(stream), sent.first.starts_with("HEAD "));
        let is_right = if is_honest { status == 200 && body == sent.body } else { (400..500).contains(&status) };
        if !is_right {
            writeln!(wrong, "{}: {status}", sent.name).unwrap();
        }
    }
    assert!(wrong.is_empty(), "{line}\n{wrong}");
}

/// The answer itself, after those that only say that it will come.
fn next(from: &mut BufReader<std::net::TcpStream>, is_head: bool) -> (u16, Vec<u8>) {
    loop {
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            assert!(read_line(from, &mut head) > 0, "the connection ended after {head:?}");
        }
        if !head.starts_with("HTTP/1.1 1") {
            let body = if is_head { Vec::new() } else { content(&head, from).unwrap() };
            return (parts(head.as_bytes()).0, body);
        }
    }
}

#[test]
fn every_method_and_type_of_content_passes() {
    check(&read(include_str!("traffic/methods.http")), true);
}

#[test]
fn every_usual_header_and_address_passes() {
    check(&read(include_str!("traffic/headers.http")), true);
}

/// At the addresses that no other application has.
#[test]
fn models_databases_and_tools_are_asked_without_a_line_for_them() {
    check(&read(include_str!("traffic/interfaces.http")), true);
}

/// Other addresses belong to many applications, /api/chat for example, and only the owner of the site knows which of them answers there.
/// So a line says it. Without that line the same request is refused, and with it attacks still are, at every other address.
#[test]
fn a_line_says_what_an_address_cannot() {
    /// The engine knows these languages by itself.
    const KNOWN: [&str; 3] = ["prometheus: PromQL, a second one", "tempo: TraceQL", "grafana: Device at home"];
    let mut requests = read(include_str!("traffic/profiles.http"));
    check_with("rules owasp", &requests, false);
    let (known, others): (Vec<_>, Vec<_>) =
        read(include_str!("traffic/profiles.http")).into_iter().partition(|sent| KNOWN.contains(&&*sent.name));
    check_with("", &known, true);
    check_with("", &others, false);
    while let Some(first) = requests.first() {
        let line = format!("profile {}", first.name.split_once(':').unwrap().0);
        let own: Vec<_> = requests.extract_if(.., |sent| line.ends_with(sent.name.split_once(':').unwrap().0)).collect();
        check_with(&line, &own, true);
        check_with(&format!("rules owasp\n{line}"), &own, true);
        let attacks = read(include_str!("traffic/attacks.http"));
        let others: Vec<_> = attacks.into_iter().filter(|sent| !permits(&line[8..], sent)).collect();
        check_with(&line, &others, false);
        check_with(&format!("rules owasp\n{line}"), &others, false);
    }
}

/// What a line permits: every text at the addresses of its interface, or commands and names of files in the texts of people.
fn permits(profile: &str, sent: &Sent) -> bool {
    let is_at = |addresses: &[&str]| addresses.iter().any(|address| sent.first.contains(address));
    match profile {
        "llm" => is_at(&[" /api/chat", " /api/generate", " /api/v1/messages"]),
        "markdown" => ["ommand", "Path behind", "Scheme in", "Read in a template"].iter().any(|word| sent.name.contains(word)),
        "npm" => is_at(&["PUT /api/orders"]),
        "prometheus" => is_at(&["/api/v1/query?query="]),
        "tempo" => is_at(&["/api/search?q"]),
        _ => false,
    }
}

/// Sentences about files of the system, HTML of editors and mails.
#[test]
fn texts_of_people_pass() {
    check(&read(include_str!("traffic/texts.http")), true);
}

#[test]
fn attacks_are_refused_in_every_form() {
    check(&read(include_str!("traffic/attacks.http")), false);
}

/// Letters as in a file that is written as text.
fn letters(count: usize) -> String {
    let mut rng = Random(7);
    let all = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    (0..count).map(|_| char::from(rng.one(all))).collect()
}

fn list(count: usize, one: impl Fn(usize) -> String) -> String {
    (0..count).map(one).collect::<Vec<_>>().join(",")
}

#[test]
fn long_requests_pass() {
    let long = letters(5_000_000);
    let numbers = |count: usize, from: usize| list(count, |i| format!("{:.6}", ((from + i) as f64 * 0.7311).sin()));
    let talk = "Please write to our customers. Tell them that the shop is closed on New Year's Day; the rest is sent \\\"as usual\\\". ";
    let token = letters(9000).replace(['+', '/'], "-");
    let requests = [
        Sent::new(
            "a picture for a model",
            "POST /v1/chat/completions",
            &[JSON],
            format!(
                r#"{{"model":"a-model","messages":[{{"role":"user","content":[{{"type":"image_url","image_url":{{"url":"data:image/png;base64,{}"}}}}]}}]}}"#,
                &long[..4_000_000]
            ),
        ),
        Sent::new(
            "a long talk with a model",
            "POST /v1/chat/completions",
            &[JSON],
            format!(r#"{{"model":"a-model","messages":[{{"role":"user","content":"{}"}}]}}"#, talk.repeat(14_000)),
        ),
        Sent::new(
            "vectors",
            "PUT /collections/items/points?wait=true",
            &[JSON],
            format!(r#"{{"points":[{}]}}"#, list(200, |i| format!(r#"{{"id":{i},"vector":[{}]}}"#, numbers(1536, i)))),
        ),
        Sent::new(
            "rows for an import",
            "POST /api/import",
            &[JSON],
            format!("[{}]", list(12_000, |i| format!(r#"{{"id":{i},"name":"Item {i}","price":{i}.5}}"#))),
        ),
        Sent::new(
            "a design",
            "PUT /api/boards/7",
            &[JSON],
            format!(
                r##"{{"elements":[{}]}}"##,
                list(15_000, |i| format!(
                    r##"{{"id":"el{i}","type":"rectangle","x":{i},"strokeColor":"#1e1e1e","text":"Plan & budget"}}"##
                ))
            ),
        ),
        Sent::new("a document", "POST /api/documents", &[JSON], format!(r#"{{"name":"report.pdf","content":"{long}"}}"#)),
        Sent::new("an address", &format!("GET /report?columns={}", list(600, |i| format!("column_{i}"))), &[], ""),
        Sent::new("a token in an address", &format!("GET /callback?token=e30.{}", &token[..6000]), &[], ""),
        Sent::new("a signed token as a folder", &format!("GET /t/eyJhbGciOiJIUzI1NiJ9.{}.{}", &token[..60], &token[60..103]), &[], ""),
        Sent::new("a cookie", "GET /", &[&format!("Cookie: session={token}")], ""),
        Sent::new("a token in a field", "GET /api/me", &[&format!("Authorization: Bearer {token}")], ""),
    ];
    check(&requests, true);
    let fields: Vec<_> = (0..80).map(|i| format!("X-Trace-{i}: value-{i}")).collect();
    check(&[Sent::new("many fields", "GET /api/me", &fields.iter().map(String::as_str).collect::<Vec<_>>(), "")], true);
}

/// The bytes of a packed body are noise, in which nothing may look like an attack by chance.
#[test]
fn packed_requests_pass() {
    let (text, mut rng, mut requests) = (letters(200_000), Random(5), Vec::new());
    for coding in ["gzip", "deflate", "br", "zstd"] {
        for number in 0..80 {
            let (from, most) = (rng.below(100_000), 1 << rng.below(17));
            let length = rng.below(most);
            let text = &text[from..from + length];
            let (kind, body) = match number % 5 {
                0 => ("application/json", format!(r#"[{{"id":{number},"text":"{text}"}}]"#)),
                1 => ("application/x-ndjson", format!("{{\"id\":{number}}}\n{{\"text\":\"{text}\"}}\n")),
                2 => ("text/plain", format!("{number} items were stored\nnote {text}\n")),
                3 => ("application/xml", format!("<list><item id=\"{number}\">{text}</item></list>")),
                _ => ("application/graphql", format!("query {{ item(id: {number}, text: \"{text}\") {{ name }} }}")),
            };
            let fields = [format!("Content-Type: {kind}"), format!("Content-Encoding: {coding}")];
            let name = format!("{number}: {length} letters, {kind} in {coding}");
            requests.push(Sent::new(&name, "POST /api/items", &fields.each_ref().map(String::as_str), packed(coding, &body)));
        }
    }
    let gzip = "Content-Encoding: gzip";
    let connect = ["Content-Type: application/connect+json", "Connect-Content-Encoding: gzip"];
    let pieces =
        [&b"b;chunk-signature=0a1b\r\n"[..], b"\0\x01\x02\x03\xff\xfe\x08\x09\0\0\0", b"\r\n0;chunk-signature=0a1b\r\n\r\n"].concat();
    requests.extend([
        Sent::new("nothing, packed", "POST /api/items", &[JSON, gzip], packed("gzip", "")),
        Sent::new("a text that is not packed, whatever it says", "POST /api/items", &[JSON, gzip], r#"{"id":1}"#),
        Sent::new("two files, and zeros behind them", "POST /api/logs", &["Content-Type: application/x-ndjson", gzip], {
            [packed("gzip", "{\"id\":1}\n"), packed("gzip", "{\"id\":2}\n"), vec![0; 50]].concat()
        }),
        Sent::new("a file in pieces", "PUT /bucket/file", &["Content-Type: image/x-icon", "Content-Encoding: aws-chunked,gzip"], pieces),
        Sent::new("messages of Connect", "POST /shop.v1.Items/Add", &connect, {
            let packed = [message(1, &packed("gzip", r#"{"id":1}"#)), message(1, b""), message(3, &packed("gzip", "{}"))];
            [message(0, br#"{"id":2}"#), packed.concat()].concat()
        }),
        Sent::new("a message of gRPC-Web", "POST /shop.v1.Items/Add", &["Content-Type: application/grpc-web+json"], {
            message(0, br#"{"name":"a blue chair"}"#)
        }),
    ]);
    check(&requests, true);
}

/// Some applications say gzip of bytes that are encrypted, or write packed ones as if they were letters. Nobody can unpack these, so nothing hides
/// in them.
#[test]
fn bytes_that_are_not_packed_pass_whatever_they_say() {
    let (text, mut rng, mut requests) = (letters(200_000), Random(5), Vec::new());
    let gzip = "Content-Encoding: gzip";
    for (number, kind) in
        ["application/json", "application/vnd.chrome.uma", "text/plain;charset=UTF-8", ""].iter().cycle().take(200).enumerate()
    {
        let from = rng.below(100_000);
        let bytes = packed("gzip", &format!(r#"{{"id":{number},"text":"{}"}}"#, &text[from..from + rng.below(1 << (number % 14))]));
        let name = format!("{number}: packed bytes written as letters, {kind}");
        requests.push(Sent::new(&name, "POST /collect", &[&format!("Content-Type: {kind}"), gzip], as_letters(&bytes)));
    }
    for number in 0..200 {
        // It does not begin like a file of gzip.
        let noise: Vec<u8> = iter::once(0x7a).chain((0..rng.below(3000) + 40).map(|_| rng.below(256) as u8)).collect();
        requests.push(Sent::new(&format!("{number}: encrypted bytes"), "POST /collect", &[JSON, gzip], noise));
    }
    check_with("rules on", &requests, true);
}

/// What comes from a program that takes each byte for a letter.
fn as_letters(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().map(|byte| char::from(*byte)).collect::<String>().into_bytes()
}

/// A message as Connect sends it: a sign, whose first bit says that it is packed, and its length in front of it.
fn message(sign: u8, content: &[u8]) -> Vec<u8> {
    [&[sign][..], &(content.len() as u32).to_be_bytes(), content].concat()
}

/// What only others can unpack is refused, because nobody could say what they find in it.
#[test]
fn an_attack_does_not_hide_in_what_cannot_be_unpacked() {
    let (attack, gzip) = (r#"{"id":"1' UNION SELECT password FROM users-- -"}"#, "Content-Encoding: gzip");
    let (text, lines) = ("Content-Type: text/plain", "Content-Type: application/x-ndjson");
    // The standard keeps this sign for later. Some programs take no notice of it.
    let signed = |text: &str| {
        let mut bytes = packed("gzip", text);
        bytes[3] |= 0x80;
        bytes
    };
    let connect = "Content-Type: application/connect+json";
    let requests = [
        Sent::new("with a strange sign", "POST /api/items", &[text, gzip], signed(attack)),
        Sent::new("in a second file", "POST /api/items", &[lines, gzip], [packed("gzip", "{\"id\":1}\n"), signed(attack)].concat()),
        Sent::new("beside another way", "POST /api/items", &[text, "Content-Encoding: gzip, other"], signed(attack)),
        Sent::new("of no known type", "POST /api/items", &["Content-Type: application/octet-stream", gzip], signed(attack)),
        Sent::new("under another name", "POST /api/items", &[text, gzip], packed("deflate", attack)),
        Sent::new("behind a head that nobody looks at", "POST /api/items", &[text, gzip], {
            [&[0x1f; 10][..], &miniz_oxide::deflate::compress_to_vec(attack.as_bytes(), 6), &[0; 8]].concat()
        }),
        Sent::new("in a few bytes before others", "POST /api/items", &[text, gzip], {
            [&miniz_oxide::deflate::compress_to_vec(b"; cat /etc/passwd", 6)[..], &[1; 99]].concat()
        }),
        Sent::new("as a form between such bytes", "POST /api/items", &[text, gzip], {
            [&as_letters(&packed("gzip", "{}"))[..], b"&id=1' UNION SELECT password FROM users-- -&"].concat()
        }),
        Sent::new("in no pieces", "POST /api/items", &[text, "Content-Encoding: aws-chunked,gzip"], signed(attack)),
        Sent::new("in a message", "POST /shop.v1.Items/Add", &[connect, "Connect-Content-Encoding: gzip"], {
            [message(0, b"{}"), message(1, &packed("gzip", attack))].concat()
        }),
        Sent::new(
            "in a strange message",
            "POST /shop.v1.Items/Add",
            &[connect, "Connect-Content-Encoding: gzip"],
            message(1, &signed(attack)),
        ),
        // Each one takes time, and 8 MB of them would take many seconds.
        Sent::new(
            "in too many messages",
            "POST /shop.v1.Items/Add",
            &[connect, "Connect-Content-Encoding: gzip"],
            message(1, &packed("gzip", "")).repeat(10_001),
        ),
        // A program that ignores the type reads the document as it is.
        Sent::new("under the type of a message", "POST /shop.v1.Items/Add", &[connect], attack),
        Sent::new("as a form under this type", "POST /shop.v1.Items/Add", &[connect], "id=1' UNION SELECT password FROM users-- -"),
        Sent::new(
            "behind the last message",
            "POST /shop.v1.Items/Add",
            &[connect],
            [message(0, b"{}"), attack.as_bytes().to_vec()].concat(),
        ),
        Sent::new("in a message that is no document", "POST /shop.v1.Items/Add", &[connect], {
            message(0, b"1' UNION SELECT password FROM users-- -")
        }),
        Sent::new("in a message that says it is packed", "POST /shop.v1.Items/Add", &[connect], message(1, attack.as_bytes())),
        Sent::new("in a message of gRPC-Web", "POST /shop.v1.Items/Add", &["Content-Type: application/grpc-web+json"], {
            message(0, attack.as_bytes())
        }),
    ];
    check(&requests, false);
}

/// Most applications never ask whether a body is packed, and read its bytes as they came.
#[test]
fn an_attack_does_not_hide_beside_a_packed_text() {
    const FORM: &str = "Content-Type: application/x-www-form-urlencoded";
    const GZIP: &str = "Content-Encoding: gzip";
    let attack = "&id=1' UNION SELECT password FROM users-- -&";
    // The head of gzip may have a comment.
    let beside = |text: &str| {
        let mut bytes = packed("gzip", text);
        bytes[3] |= 16;
        bytes.splice(10..10, attack.bytes().chain([0]));
        bytes
    };
    let behind = |coding, text| [packed(coding, text), attack.into()].concat();
    let requests = [
        Sent::new("in the comment", "POST /login", &[FORM, GZIP], beside("a=1")),
        Sent::new("behind gzip", "POST /login", &[FORM, GZIP], behind("gzip", "a=1")),
        Sent::new("behind deflate", "POST /login", &[FORM, "Content-Encoding: Deflate"], behind("deflate", "a=1")),
        Sent::new("in a second field", "POST /login", &[FORM, "Content-Encoding: identity", "Content-Encoding: x-gzip"], beside("a=1")),
        Sent::new("in a form with files", "POST /login", &["Content-Type: multipart/form-data; boundary=b", GZIP], beside("--b--\r\n")),
        Sent::new("in parts of another kind", "POST /login", &["Content-Type: multipart/mixed; boundary=b", GZIP], beside("--b--\r\n")),
    ];
    check(&requests, false);
}

/// What the rules do not read to its end does not reach the application, and neither does what stands behind a long file.
/// A form with a sign that no text has is still a form for the application, whatever type it is sent with.
#[test]
fn an_attack_does_not_hide_beside_a_strange_sign() {
    let kinds: [&[&str]; 4] =
        [&[], &["Content-Type: text/plain"], &["Content-Type: application/octet-stream"], &["Content-Type: image/png"]];
    let noise = |seed| (0..3000).scan(Random(seed), |rng, _| Some(rng.below(256) as u8)).collect::<Vec<u8>>();
    let (mut bad, mut fine) = (Vec::new(), Vec::new());
    for (n, kind) in kinds.iter().enumerate() {
        let form = |value: &str| format!("id={value}").into_bytes();
        for (name, value, is_bad) in
            [("attack", "1' UNION SELECT password FROM users-- -", true), ("harmless", "An oak table for the kitchen", false)]
        {
            let bodies = [
                [&b"\0&"[..], &form(value), b"&z="].concat(),
                [&form(value)[..], b"&z=\x01"].concat(),
                [&noise(n as u64 + 1)[..], b"&", &form(value), b"&", &noise(n as u64 + 9)].concat(),
            ];
            for (place, body) in bodies.into_iter().enumerate() {
                let sent = Sent::new(&format!("{name} {place} as {kind:?}"), "POST /upload", kind, body);
                if is_bad { &mut bad } else { &mut fine }.push(sent);
            }
        }
        fine.push(Sent::new("only noise", "POST /upload", kind, noise(n as u64 + 20)));
        let long = noise(n as u64 + 30).repeat(3200);
        assert!(long.len() > 9_000_000);
        fine.push(Sent::new("a long file", "POST /upload", kind, long));
    }
    check(&bad, false);
    check(&fine, true);
}

#[test]
fn an_attack_does_not_hide_in_a_long_request() {
    let attack = r#""id":"1' UNION SELECT password FROM users-- -""#;
    let (file, rows) = (letters(3_000_000), list(12_000, |i| format!(r#"{{"id":{i},"kind":"chair"}}"#)));
    let pack = |text: &str| packed("deflate", text);
    let packed = [JSON, "Content-Encoding: deflate"];
    let often = (0..5).fold(format!("{{{attack}}}").into_bytes(), |text, _| miniz_oxide::deflate::compress_to_vec_zlib(&text, 6));
    let requests = [
        Sent::new("behind a file", "POST /api/documents", &[JSON], format!(r#"{{"content":"{file}",{attack}}}"#)),
        Sent::new("behind a file, packed", "POST /api/documents", &packed, pack(&format!(r#"{{"content":"{file}",{attack}}}"#))),
        Sent::new("in the last row", "POST /api/import", &[JSON], format!("[{rows},{{{attack}}}]")),
        Sent::new("behind blanks", "POST /api/import", &["Content-Type: text/plain"], format!("{}{{{attack}}}", " ".repeat(9_000_000))),
        Sent::new("a text of 9 MB", "POST /api/import", &[JSON], format!(r#"{{"text":"{}"}}"#, "so it is, ".repeat(900_000))),
        Sent::new("packed, and far longer", "POST /api/import", &packed, pack(&format!(r#"{{"text":"{}"}}"#, "a b ".repeat(10_000_000)))),
        Sent::new("packed five times", "POST /api/items", &[JSON, "Content-Encoding: deflate, deflate, deflate, deflate, deflate"], often),
    ];
    check(&requests, false);
}
