//! Everything that a client may send on a connection with HTTP/2 after its first line, in whatever pieces it comes.
#![no_main]
use http::{
    Fields, check_answer, check_trailers,
    http2::{Code, Connection, Error, Handler, Limits, hpack::Decoder},
};
use jetgate_fuzz::{in_lower_case, pieces};
use libfuzzer_sys::fuzz_target;
use std::{collections::BTreeMap, mem};

/// Those of the server.
const LIMITS: Limits =
    Limits { streams: 128, stream_window: 1024 * 1024, connection_window: 1024 * 1024, fields: 32 << 10, extended_connect: true };
const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const FIELDS: [(&[u8], &[u8]); 2] = [(b"Content-Type", b"text/plain"), (b"x-answer", b"42")];
static BODY: [u8; 40_000] = [b'x'; 40_000];

fuzz_target!(|input: &[u8]| {
    let (pieces, whole) = pieces(input);
    let (at_once, in_pieces) = (listen(&[whole]), listen(&pieces));
    // Who sends more pieces may send more frames without use, so one of both can end for this reason alone.
    let is_tired = |heard: &Heard| matches!(heard.1, Err(Error { code: Code::EnhanceYourCalm, .. }));
    if !is_tired(&at_once) && !is_tired(&in_pieces) {
        assert_eq!(at_once, in_pieces);
    }
    answer(&pieces);
});

#[derive(Debug, PartialEq)]
enum Event {
    Request(u32, Vec<(Vec<u8>, Vec<u8>)>, Option<u64>, bool),
    Data(u32, Vec<u8>, bool),
    Trailers(u32, Vec<(Vec<u8>, Vec<u8>)>),
    Reset(u32),
}

/// Writes down what comes, and checks what the connection promises to its handler.
#[derive(Default)]
struct Application {
    events: Vec<Event>,
    /// For every open request the length that it announced, and how much of its body has come.
    open: BTreeMap<u32, (Option<u64>, u64)>,
    unanswered: Vec<u32>,
    read: Vec<(u32, usize)>,
}

impl Handler for Application {
    fn request(&mut self, stream: u32, fields: Fields, length: Option<u64>, end: bool) {
        assert!(fields.size() <= LIMITS.fields as usize, "more fields than allowed");
        assert!(!end || length.unwrap_or(0) == 0, "the announced body is missing");
        assert!(self.open.insert(stream, (length, 0)).is_none(), "a second request on the same stream");
        assert!(self.open.len() <= LIMITS.streams as usize, "more requests at the same time than allowed");
        self.unanswered.push(stream);
        self.events.push(Event::Request(stream, in_lower_case(fields.iter()), length, end));
    }

    fn data(&mut self, stream: u32, bytes: &[u8], end: bool) {
        let (length, seen) = self.open.get_mut(&stream).expect("a body without its request");
        *seen += bytes.len() as u64;
        assert!(length.is_none_or(|length| *seen == length || *seen < length && !end), "a body of another length than announced");
        self.read.push((stream, bytes.len()));
        match self.events.last_mut() {
            Some(Event::Data(last, all, ended)) if *last == stream && !*ended => {
                all.extend_from_slice(bytes);
                *ended = end;
            }
            _ if bytes.is_empty() && !end => {}
            _ => self.events.push(Event::Data(stream, bytes.to_vec(), end)),
        }
    }

    fn trailers(&mut self, stream: u32, fields: Fields) {
        let (length, seen) = self.open[&stream];
        assert!(length.is_none_or(|length| seen == length), "a body of another length than announced");
        assert!(fields.size() <= LIMITS.fields as usize, "more fields than allowed");
        self.events.push(Event::Trailers(stream, in_lower_case(fields.iter())));
    }

    fn reset(&mut self, stream: u32) {
        self.open.remove(&stream);
        self.unanswered.retain(|&other| other != stream);
        // How much of a broken body came before that may depend on the pieces.
        self.events.retain(|event| !matches!(event, Event::Data(of, ..) if *of == stream));
        self.events.push(Event::Reset(stream));
    }

    fn writable(&mut self, _stream: u32) {}
}

/// What was heard, how it ended, and whether no request is open.
type Heard = (Vec<Event>, Result<(), Error>, bool);

/// An application that never answers.
fn listen(pieces: &[&[u8]]) -> Heard {
    let (mut connection, mut application) = (Connection::new(LIMITS), Application::default());
    let mut result = connection.receive(PREFACE, &mut application);
    for piece in pieces {
        result = result.and_then(|()| connection.receive(piece, &mut application));
    }
    let sent: usize = pieces.iter().map(|piece| piece.len()).sum();
    let output = connection.output();
    assert!(output.len() <= 1024 + 8 * sent, "{} bytes come back for {sent}", output.len());
    check(output);
    (application.events, result, connection.is_idle())
}

/// An application that answers in between: at once, in parts, later, or not at all.
fn answer(pieces: &[&[u8]]) {
    let (mut connection, mut application) = (Connection::new(LIMITS), Application::default());
    let mut unsent = Vec::new();
    for piece in [&[PREFACE], pieces].concat() {
        if connection.receive(piece, &mut application).is_err() {
            break;
        }
        for (stream, bytes) in application.read.drain(..) {
            connection.consumed(stream, bytes);
        }
        for stream in mem::take(&mut application.unanswered) {
            match (piece.len() + stream as usize / 2) % 8 {
                0 => connection.respond(stream, 200, FIELDS, true),
                1 => connection.reset(stream, Code::Cancel),
                2 => {
                    connection.respond(stream, 200, [], false);
                    connection.trailers(stream, FIELDS);
                }
                3 => {
                    connection.informational(stream, 103, FIELDS);
                    application.unanswered.push(stream);
                    continue;
                }
                4 => {
                    connection.shutdown();
                    application.unanswered.push(stream);
                    continue;
                }
                _ => {
                    connection.respond(stream, 404, FIELDS, false);
                    unsent.push((stream, BODY.len()));
                    continue;
                }
            }
            application.open.remove(&stream);
        }
        unsent.retain_mut(|(stream, left)| {
            *left -= connection.send(*stream, &BODY[..*left], true);
            if *left == 0 {
                application.open.remove(stream);
            }
            *left > 0
        });
    }
    check(connection.output());
}

/// Whole frames go to the client, none longer than every client takes, and our own decoder reads the fields in them.
fn check(mut output: &[u8]) {
    let mut decoder = Decoder::default();
    while !output.is_empty() {
        let (head, rest) = output.split_first_chunk::<9>().expect("half a frame");
        let length = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
        assert!(length <= 16_384, "a frame of {length} bytes");
        let (payload, next) = rest.split_at_checked(length).expect("half a frame");
        if head[3] == 1 {
            let mut fields = decoder.decode(payload, 1 << 16).expect("our own fields").expect("only a few");
            if fields.get(b":status").is_some() {
                check_answer(&mut fields).expect("a proper answer");
            } else {
                check_trailers(&fields).expect("proper trailers");
            }
        }
        output = next;
    }
}
