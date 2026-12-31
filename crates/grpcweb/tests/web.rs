//! The types and the bodies of gRPC-Web, checked against a slow base64 of the test's own.

use std::hint::black_box;
use std::time::Instant;

use grpcweb::{Answer, Form, Request, Wrong, answer_type, form, wanted};

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Random numbers that are the same in every run (splitmix64).
struct Dice(u64);

impl Dice {
    fn roll(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mixed = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ (mixed >> 31)
    }

    fn below(&mut self, end: usize) -> usize {
        (self.roll() % end as u64) as usize
    }

    fn bytes(&mut self, count: usize) -> Vec<u8> {
        (0..count).map(|_| self.roll() as u8).collect()
    }

    /// Cuts `bytes` into pieces of 0 to `most` bytes.
    fn pieces<'a>(&mut self, mut bytes: &'a [u8], most: usize) -> Vec<&'a [u8]> {
        let mut pieces = Vec::new();
        while !bytes.is_empty() {
            let (piece, rest) = bytes.split_at(self.below(most + 1).min(bytes.len()));
            pieces.push(piece);
            bytes = rest;
        }
        pieces
    }
}

fn encoded(bytes: &[u8]) -> Vec<u8> {
    let mut text = Vec::new();
    for group in bytes.chunks(3) {
        let number = group.iter().fold(0_usize, |number, byte| number * 256 + usize::from(*byte));
        let number = number << (8 * (3 - group.len()));
        let signs = [number >> 18, number >> 12, number >> 6, number].map(|value| ALPHABET[value % 64]);
        text.extend_from_slice(&signs[..=group.len()]);
        text.resize(text.len().next_multiple_of(4), b'=');
    }
    text
}

fn decoded(text: &[u8]) -> Vec<u8> {
    let value = |sign: &u8| ALPHABET.iter().position(|known| known == sign).unwrap();
    let mut bytes = Vec::new();
    for group in text.chunks(4) {
        let signs = group.iter().position(|sign| *sign == b'=').unwrap_or(4);
        assert!(group.len() == 4 && signs > 1 && group[signs..].iter().all(|sign| *sign == b'='));
        let number = group[..signs].iter().fold(0_usize, |number, sign| number * 64 + value(sign));
        let number = (number << (6 * (4 - signs))) as u32;
        bytes.extend_from_slice(&number.to_be_bytes()[1..signs]);
    }
    bytes
}

/// What goes to the application when the body comes in these pieces, and how it ends.
fn read(form: Form, pieces: &[&[u8]]) -> (Vec<u8>, Result<(), Wrong>) {
    let mut out = Vec::new();
    let mut request = Request::new(form);
    let read = pieces.iter().try_for_each(|piece| request.read(piece, &mut out));
    (out, read.and_then(|()| request.end()))
}

/// The frames of a body, each with its flags and its content.
fn frames(mut body: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut frames = Vec::new();
    while let Some((&[flags, a, b, c, d], rest)) = body.split_first_chunk() {
        let (content, rest) = rest.split_at(u32::from_be_bytes([a, b, c, d]) as usize);
        frames.push((flags, content.to_vec()));
        body = rest;
    }
    assert!(body.is_empty(), "a frame ends too early");
    frames
}

#[test]
fn a_type_names_form_and_format() {
    use Form::{Binary, Text};
    for (sent, expected) in [
        ("application/grpc-web", Some((Binary, "application/grpc"))),
        ("application/grpc-web+proto", Some((Binary, "application/grpc+proto"))),
        ("application/grpc-web+json", Some((Binary, "application/grpc+json"))),
        ("application/grpc-web+vnd.shop-1", Some((Binary, "application/grpc+vnd.shop-1"))),
        ("application/grpc-web ; charset=utf-8", Some((Binary, "application/grpc"))),
        ("application/grpc-web-text", Some((Text, "application/grpc"))),
        ("application/grpc-web-text+proto", Some((Text, "application/grpc+proto"))),
        ("application/grpc-web-text+thrift;charset=utf-8", Some((Text, "application/grpc+thrift"))),
        (" Application/gRPC-Web-TEXT+Proto ", Some((Text, "application/grpc+proto"))),
        ("", None),
        ("application/grpc", None),
        ("application/grpc+proto", None),
        ("application/grpc-we", None),
        ("application/grpc-website", None),
        ("application/grpc-web-", None),
        ("application/grpc-web-texts", None),
        ("application/grpc-web+", None),
        ("application/grpc-web proto", None),
        ("application/grpc-web+a\r\nx: b", None),
        ("application/grpc-web, application/grpc-web", None),
        ("text/plain; a=application/grpc-web", None),
    ] {
        let expected = expected.map(|(form, name)| (form, name.as_bytes().to_vec()));
        assert_eq!(form(sent.as_bytes()), expected, "{sent:?}");
    }
}

#[test]
fn the_answer_has_the_form_that_the_visitor_wants() {
    use Form::{Binary, Text};
    for (form, accept, expected) in [
        (Binary, "*/*", Binary),
        (Text, "*/*", Text),
        (Text, "", Text),
        (Binary, "application/grpc", Binary),
        (Binary, "application/grpc-web-text", Text),
        (Binary, "text/html, Application/gRPC-Web-Text+proto;q=0.5", Text),
        (Binary, "application/grpc-web-text, application/grpc-web", Text),
        (Text, "application/grpc-web, application/grpc-web-text", Text),
        (Text, "application/grpc-web+proto", Binary),
        (Binary, "application/grpc-web+proto, application/grpc-web-text+proto;q=0", Binary),
        (Text, "application/grpc-web;q=0.8, application/grpc-web-text; Q=0.5", Binary),
        (Binary, "application/grpc-web;q=0.8, application/grpc-web-text;q=0.81", Text),
        (Binary, "application/grpc-web-text;q=0", Binary),
        (Text, "application/grpc-web-text;q=0, */*", Binary),
        (Binary, "application/grpc-web;q=0.1, application/*;q=0.001, */*", Binary),
        (Binary, "application/grpc-web-text;charset=utf-8;q=1.000, application/grpc-web;q=0.999", Text),
    ] {
        assert_eq!(wanted(form, Some(accept.as_bytes())), expected, "{form:?} and {accept:?}");
        assert_eq!(wanted(form, None), form);
    }
    for (form, sent, expected) in [
        (Binary, "application/grpc", Some("application/grpc-web+proto")),
        (Text, "application/grpc", Some("application/grpc-web-text+proto")),
        (Binary, "application/grpc+json", Some("application/grpc-web+json")),
        (Text, "Application/gRPC+Proto; charset=utf-8", Some("application/grpc-web-text+proto")),
        (Binary, "text/html", None),
        (Binary, "application/grpcs", None),
        (Text, "application/grpc-web-text", None),
        (Text, "", None),
    ] {
        let expected = expected.map(|name| name.as_bytes().to_vec());
        assert_eq!(answer_type(form, sent.as_bytes()), expected, "{form:?} and {sent:?}");
    }
}

#[test]
fn base64_is_that_of_the_standard() {
    for (bytes, text) in
        [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foob", "Zm9vYg=="), ("fooba", "Zm9vYmE="), ("foobar", "Zm9vYmFy")]
    {
        let mut out = Vec::new();
        Answer::new(Form::Text).write(bytes.as_bytes(), &mut out);
        assert_eq!(out, text.as_bytes());
        assert_eq!(read(Form::Text, &[text.as_bytes()]), (bytes.as_bytes().to_vec(), Ok(())));
    }
}

#[test]
fn a_request_arrives_as_it_was_sent() {
    let mut dice = Dice(1);
    for round in 0..600 {
        let count = dice.below(700);
        let body = dice.bytes(count);
        // A sender may end every piece with padding, so it also stands in the middle of the text.
        let pieces = dice.pieces(&body, [3, 60, 5000][round % 3]);
        let mut text: Vec<u8> = pieces.into_iter().flat_map(encoded).collect();
        while round % 2 == 0 && text.last() == Some(&b'=') {
            text.pop();
        }
        for most in [1, 7, 200, 5000] {
            assert_eq!(read(Form::Text, &dice.pieces(&text, most)), (body.clone(), Ok(())));
            assert_eq!(read(Form::Binary, &dice.pieces(&body, most)), (body.clone(), Ok(())));
        }
    }
}

#[test]
fn what_is_no_base64_is_refused() {
    use Wrong::{Sign, Unfinished};
    for (text, bytes, wrong) in [
        ("=", "", Sign(b'=')),
        ("Q", "", Unfinished),
        ("Q=", "", Sign(b'=')),
        ("QQ=", "A", Unfinished),
        ("QQ=A", "A", Sign(b'A')),
        ("QQ===", "A", Sign(b'=')),
        ("QQ==Q", "A", Unfinished),
        ("QUI==", "AB", Sign(b'=')),
        ("QUJD=", "ABC", Sign(b'=')),
        ("QUJDQ", "ABC", Unfinished),
        ("QU JD", "A", Sign(b' ')),
        ("QUJD\r\n", "ABC", Sign(b'\r')),
        ("-_-_", "", Sign(b'-')),
    ] {
        for size in [1, 100] {
            let pieces: Vec<&[u8]> = text.as_bytes().chunks(size).collect();
            assert_eq!(read(Form::Text, &pieces), (bytes.as_bytes().to_vec(), Err(wrong)), "{text:?}");
        }
    }

    // Every byte, in a short text and in one that is long enough to be unpacked at once.
    for byte in 0..=255 {
        for text in [[byte; 4].as_slice(), &[byte; 64]] {
            assert_eq!(read(Form::Text, &[text]).1.is_ok(), ALPHABET.contains(&byte), "{byte}");
        }
    }

    // A wrong sign at every place. What stands before it has gone out.
    let body = Dice(2).bytes(150);
    for at in 0..200 {
        for byte in [0, b'\n', b' ', b'-', b'_', 0x80, 0xff] {
            let mut text = encoded(&body);
            text[at] = byte;
            assert_eq!(read(Form::Text, &[&text]), (body[..at * 3 / 4].to_vec(), Err(Sign(byte))));
        }
    }

    let mut out = Vec::new();
    let mut request = Request::new(Form::Text);
    assert_eq!(request.read(b"QUJD*", &mut out), Err(Sign(b'*')));
    assert_eq!(request.read(b"QUJD", &mut out), Err(Sign(b'Q')), "it stays wrong");
    assert_eq!(out, b"ABC");
    assert_eq!(request.end(), Err(Unfinished));
}

#[test]
fn an_answer_ends_with_a_frame_of_trailers() {
    let mut body = Vec::new();
    let mut answer = Answer::new(Form::Text);
    answer.write(b"\0\0\0\0\x02hi", &mut body);
    answer.end([(b"Grpc-Status".as_slice(), b"0".as_slice())].into_iter(), &mut body);
    assert_eq!(body, b"AAAAAAJoaQ==gAAAABBncnBjLXN0YXR1czogMA0K");

    let trailers = [
        ("Grpc-Status", "0"),
        ("x-both", "a\r\nb: c"),
        ("x-return", "a\rb"),
        ("x-line", "a\nb"),
        ("x-zero", "a\0b"),
        ("grpc-message", "a%20b: c"),
        (":status", "200"),
        ("x\r\ny", "1"),
        ("", "1"),
        ("x-empty", ""),
    ];
    let mut dice = Dice(3);
    for round in 0..400 {
        let form = [Form::Binary, Form::Text][round % 2];
        let plain = |body: &[u8]| if form == Form::Text { decoded(body) } else { body.to_vec() };
        let mut messages = Vec::new();
        let mut sent = Vec::new();
        for _ in 0..dice.below(5) {
            let (flags, count) = (dice.below(2) as u8, dice.below(400));
            let content = dice.bytes(count);
            sent.push(flags);
            sent.extend_from_slice(&(count as u32).to_be_bytes());
            sent.extend_from_slice(&content);
            messages.push((flags, content));
        }

        let mut body = Vec::new();
        let mut answer = Answer::new(form);
        for piece in dice.pieces(&sent, [3, 100, 5000][round % 3]) {
            let start = body.len();
            answer.write(piece, &mut body);
            assert_eq!(plain(&body[start..]), piece, "every piece can be read at once");
        }
        answer.end(trailers.iter().map(|(name, value)| (name.as_bytes(), value.as_bytes())), &mut body);
        messages.push((0x80, b"grpc-status: 0\r\ngrpc-message: a%20b: c\r\nx-empty: \r\n".to_vec()));
        assert_eq!(frames(&plain(&body)), messages);
    }
}

#[test]
fn speed() {
    let body = Dice(4).bytes(768 << 10);
    let text = encoded(&body);
    let mut out = Vec::new();
    let mut answer = Answer::new(Form::Text);
    for piece in body.chunks(12 << 10) {
        answer.write(piece, &mut out);
    }
    assert_eq!(out, text);
    out.clear();
    let mut request = Request::new(Form::Text);
    for piece in text.chunks(16 << 10) {
        request.read(piece, &mut out).unwrap();
    }
    request.end().unwrap();
    assert_eq!(out, body);
    if std::env::var_os("JETGATE_MEASURE").is_none() {
        return;
    }
    let into = best(body.len(), || {
        let mut answer = Answer::new(Form::Text);
        for piece in body.chunks(12 << 10) {
            out.clear();
            answer.write(black_box(piece), &mut out);
        }
    });
    let back = best(body.len(), || {
        let mut request = Request::new(Form::Text);
        for piece in text.chunks(16 << 10) {
            out.clear();
            request.read(black_box(piece), &mut out).unwrap();
        }
        request.end().unwrap();
    });
    println!("messages into base64 {into:.2} GB/s, out of base64 {back:.2} GB/s");
}

/// The best of ten measurements, in GB per second.
fn best(bytes: usize, mut work: impl FnMut()) -> f64 {
    let mut best = 0.0;
    for _ in 0..10 {
        let start = Instant::now();
        (0..64).for_each(|_| work());
        best = f64::max(best, (64 * bytes) as f64 / start.elapsed().as_secs_f64() / 1e9);
    }
    best
}
