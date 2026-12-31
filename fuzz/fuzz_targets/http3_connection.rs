//! Everything that a client may send on its streams over HTTP/3, in whatever pieces and order, with an application that answers, waits
//! or gives up.
#![no_main]
use bytes::BytesMut;
use http::{
    Fields,
    http3::{Arrival, Body, Endpoint, Handler, Home, Limits, Stream},
};
use jetgate_fuzz::{
    pieces,
    quic_client::{
        raw::{DATA, HANDSHAKE, Raw, Said, crypto, stream},
        world::{Line, SHORT, World},
    },
};
use libfuzzer_sys::fuzz_target;
use std::{
    collections::HashMap,
    mem,
    net::SocketAddr,
    time::{Duration, Instant},
};

const HOME: Home = Home { worker: 0, generation: 0 };
/// Four requests, and the streams on which a client says something about the connection.
const STREAMS: [u64; 8] = [0, 4, 8, 12, 2, 6, 10, 14];
const FIELDS: [(&[u8], &[u8]); 2] = [(b"Content-Type", b"text/plain"), (b"x-answer", b"42")];
static BODY: [u8; 40_000] = [b'x'; 40_000];

/// Checks what the connection promises to its handler.
#[derive(Default)]
struct Application {
    /// For every open request the length that it announced, and how much of its body has come.
    open: HashMap<Stream, (Option<u64>, u64)>,
    unanswered: Vec<Stream>,
    unread: Vec<Stream>,
}

impl Handler for Application {
    type Visitor = ();

    fn visitor(&mut self, _: Arrival) {}

    fn request(&mut self, _: &(), stream: Stream, fields: Fields, length: Option<u64>, end: bool) {
        assert!(fields.size() <= Limits::default().fields as usize, "more fields than allowed");
        assert!(!end || length.unwrap_or(0) == 0, "the announced body is missing");
        assert!(self.open.insert(stream, (length, 0)).is_none(), "a second request on the same stream");
        self.unanswered.push(stream);
        self.unread.push(stream);
    }

    fn readable(&mut self, stream: Stream) {
        self.unread.push(stream);
    }

    fn writable(&mut self, _: Stream) {}

    fn reset(&mut self, stream: Stream) {
        assert!(self.open.remove(&stream).is_some(), "a reset of nothing");
        self.unanswered.retain(|&other| other != stream);
    }
}

/// Our server and one client of it, with nothing between them.
struct Pair {
    server: Endpoint<()>,
    application: Application,
    client: Raw,
    /// The server has said that the connection ends.
    is_over: bool,
    now: Instant,
}

impl Pair {
    fn new() -> Self {
        let mut client = Raw::new(&World::new(1, Line::default()), SocketAddr::from(([10, 1, 0, 1], 5000)));
        // What says that a connection is gone goes to no id at all.
        client.is_any_id = true;
        let server = Endpoint::new(SHORT.sites.clone(), Limits::default(), HOME, [1; 32]).expect("random numbers");
        let mut line = Self { server, application: Application::default(), client, is_over: false, now: Instant::now() };
        let hello = line.client.greeting();
        hello.into_iter().for_each(|datagram| line.bring(&datagram));
        let finished = line.client.finished().expect("the answer to the hello");
        let last = [line.client.ack(HANDSHAKE), crypto(0, &finished)].concat();
        let last = line.client.seal(HANDSHAKE, &last);
        line.bring(&last);
        line
    }

    fn bring(&mut self, datagram: &[u8]) {
        self.server.receive(self.now, self.client.from, None, None, BytesMut::from(datagram), &mut self.application);
        self.go_on();
    }

    fn go_on(&mut self) {
        if self.server.deadline().is_some_and(|at| at <= self.now) {
            self.server.tick(self.now, &mut self.application);
        }
        let mut buffer = Vec::new();
        while let Some(about) = self.server.transmit(self.now, 10, &mut buffer) {
            for datagram in buffer.chunks(about.segment.unwrap_or(buffer.len())) {
                for said in self.client.open(datagram.to_vec()) {
                    self.is_over |= matches!(said, Said::Close(_));
                    assert!(said != Said::Gone || self.is_over, "the server has forgotten a connection");
                }
            }
        }
    }

    /// Reads the bodies as far as they have come.
    fn read(&mut self) {
        for stream in mem::take(&mut self.application.unread) {
            loop {
                let body = self.server.body(stream);
                // Those that are answered may be gone.
                let Some((length, seen)) = self.application.open.get_mut(&stream) else { break };
                match body {
                    Body::Data(bytes) => {
                        assert!(!bytes.is_empty(), "a piece of nothing");
                        *seen += bytes.len() as u64;
                        assert!(length.is_none_or(|length| *seen <= length), "a longer body than announced");
                    }
                    Body::End | Body::Trailers(_) => {
                        assert!(length.is_none_or(|length| *seen == length), "a shorter body than announced");
                        break;
                    }
                    Body::Nothing => break,
                    Body::Reset => {
                        self.application.open.remove(&stream);
                        self.application.unanswered.retain(|&other| other != stream);
                        break;
                    }
                }
            }
        }
    }
}

fuzz_target!(|input: &[u8]| {
    let mut line = Pair::new();
    let (mut offsets, mut unsent) = ([0_u64; STREAMS.len()], Vec::new());
    for piece in pieces(input).0 {
        let Some((&how, bytes)) = piece.split_first() else { continue };
        let which = usize::from(how % 8);
        // The rest of a long input comes in as many packets as it needs.
        let last = bytes.len().div_ceil(1000).max(1) - 1;
        for (number, part) in bytes.chunks(1000).chain(bytes.is_empty().then_some(&[][..])).enumerate() {
            let is_end = how & 8 != 0 && number == last;
            let frames = [line.client.ack(DATA), stream(STREAMS[which], offsets[which], part, is_end)].concat();
            offsets[which] += part.len() as u64;
            let datagram = line.client.seal(DATA, &frames);
            line.bring(&datagram);
        }
        line.read();
        for request in mem::take(&mut line.application.unanswered) {
            let server = &mut line.server;
            match how >> 4 {
                0 => _ = server.respond(request, 200, FIELDS.into_iter(), true),
                1 => server.reset(request),
                2 => {
                    server.respond(request, 200, FIELDS.into_iter(), false);
                    server.trailers(request, FIELDS.into_iter());
                }
                3 => {
                    server.informational(request, 103, FIELDS.into_iter());
                    line.application.unanswered.push(request);
                    continue;
                }
                4 => {
                    server.shutdown(line.now);
                    line.application.unanswered.push(request);
                    continue;
                }
                5..8 => {
                    line.application.unanswered.push(request);
                    continue;
                }
                _ => {
                    server.respond(request, 404, FIELDS.into_iter(), false);
                    unsent.push((request, BODY.len()));
                }
            }
        }
        unsent.retain_mut(|(request, left)| {
            *left -= line.server.send(*request, &BODY[..*left], true);
            *left > 0
        });
        line.now += Duration::from_millis(u64::from(how >> 4));
        line.go_on();
    }
});
