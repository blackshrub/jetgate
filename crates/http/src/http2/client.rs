//! The side of the client: one connection to an application, for many requests at the same time. What the application sends goes
//! to `Answers`, what it gets waits in a buffer.

use super::connection::*;
use super::hpack::{Decoder, Encoder};
use crate::{Fields, Invalid, check_answer, check_trailers};
use std::mem;

/// How many requests at the same time an application gets before its SETTINGS say how many it takes.
const FIRST_STREAMS: u32 = 100;

const NO_HTTP2: Error = Error { code: Code::Protocol, reason: "the application does not speak HTTP/2" };

/// Gets what the application sends. With its `end` an answer is complete and the stream is gone, also if the request was not.
pub trait Answers {
    /// An answer like 103 that comes before the real one.
    fn informational(&mut self, stream: u32, status: u16, fields: Fields);
    /// The start of the answer. `:status` is not among the fields. With `end` there is no body.
    fn head(&mut self, stream: u32, status: u16, fields: Fields, end: bool);
    /// A piece of the body, which may be empty at the `end`. Report it with `Client::consumed` once it takes no more memory. It may
    /// be as small as one byte, so keep the pieces of a body in one buffer.
    fn data(&mut self, stream: u32, bytes: &[u8], end: bool);
    /// Fields after the body, such as `grpc-status`. They end the answer.
    fn trailers(&mut self, stream: u32, fields: Fields);
    /// The application gave up or broke the rules. The stream is gone.
    fn reset(&mut self, stream: u32, code: Code);
    /// The application has not worked on this request and never will, so it may go to another one. The stream is gone.
    fn refused(&mut self, stream: u32);
    /// The last `send` did not take everything, and now there is room. Those who have waited longest come first.
    fn writable(&mut self, stream: u32);
}

/// A request whose answer is not complete.
struct Stream {
    id: u32,
    credit: Credit,
    /// What we may send. Below zero if the application made its windows smaller.
    window: i32,
    wait: Wait,
    /// The request is complete.
    sent: bool,
    /// The request was HEAD, so there is no body, whatever the answer says about its length.
    bodiless: bool,
    /// The head of the answer has come.
    answered: bool,
    /// What is missing of the body, if the application gave its length.
    left: Option<u64>,
}

/// The client side of a connection. Send what is in `output` after every call, and read no more while much of it waits. A call for
/// a stream that is gone does nothing.
pub struct Client {
    limits: Limits,
    decoder: Decoder,
    encoder: Encoder,
    output: Vec<u8>,
    /// The first frame has come.
    greeted: bool,
    /// The start of a frame whose rest has not come yet.
    partial: Vec<u8>,
    body: Body,
    /// The stream of a header block that goes on in the next frame, whether it ends the answer, and what has come of it.
    unfinished: Option<(u32, bool)>,
    block: Vec<u8>,
    /// The open streams in the order of their numbers.
    streams: Vec<Stream>,
    /// The number of the next stream.
    next: u32,
    /// How many streams the application takes at the same time.
    allowed: u32,
    credit: Credit,
    /// What we may send on all streams together, and on a new one.
    window: i32,
    first_window: i32,
    /// The streams that wait for room. Those who have waited longest come first.
    queue: Vec<u32>,
    patience: usize,
    /// The application takes no more requests.
    leaving: bool,
    failed: Option<Error>,
}

impl Client {
    /// `limits.streams` is the most requests at the same time, also if the application takes more. `extended_connect` has no effect.
    pub fn new(limits: Limits) -> Self {
        let limits = limits.clamped();
        let settings = [(ENABLE_PUSH, 0), (INITIAL_WINDOW_SIZE, limits.stream_window), (MAX_HEADER_LIST_SIZE, limits.fields)];
        let mut output = PREFACE.to_vec();
        write_settings(&settings, limits.connection_window, &mut output);
        Self {
            decoder: Decoder::default(),
            encoder: Encoder::default(),
            output,
            greeted: false,
            partial: Vec::new(),
            body: Body::default(),
            unfinished: None,
            block: Vec::new(),
            streams: Vec::new(),
            next: 1,
            allowed: FIRST_STREAMS,
            credit: Credit { open: limits.connection_window, free: 0 },
            window: FIRST_WINDOW as i32,
            first_window: FIRST_WINDOW as i32,
            queue: Vec::new(),
            patience: PATIENCE,
            leaving: false,
            failed: None,
            limits,
        }
    }

    /// Starts a request and returns its stream, or `None` if there is no `room`. `:method`, `:scheme`, `:authority` and `:path` come
    /// first. Names may have capital letters, and fields that are about an HTTP/1.1 connection are left out.
    pub fn request<'a>(&mut self, fields: impl IntoIterator<Item = (&'a [u8], &'a [u8])>, end: bool) -> Option<u32> {
        if self.room() == 0 {
            return None;
        }
        let id = self.next;
        let mut bodiless = false;
        let fields = fields.into_iter().inspect(|field| bodiless |= *field == (&b":method"[..], &b"HEAD"[..]));
        write_fields(&mut self.encoder, &mut self.output, id, None, fields, end);
        self.next += 2;
        // So many frames of no use may come for a request that is given up at once.
        self.earn(4);
        let credit = Credit { open: self.limits.stream_window, free: 0 };
        let window = self.first_window;
        self.streams.push(Stream { id, credit, window, wait: Wait::No, sent: end, bodiless, answered: false, left: None });
        Some(id)
    }

    /// How many more requests can start now.
    pub fn room(&self) -> usize {
        let most = if self.is_leaving() { 0 } else { self.allowed.min(self.limits.streams) };
        (most as usize).saturating_sub(self.streams.len())
    }

    /// How much of a body `send` would take now. If it is 0, only a `send` that finds no room brings a `writable`.
    pub fn capacity(&self, stream: u32) -> usize {
        self.sending(stream).map_or(usize::MAX, |index| self.streams[index].window.min(self.window).max(0) as usize)
    }

    /// Sends a part of the body and returns how much of it fits into the windows of the application. If that is not all, there comes
    /// a `writable` for the rest. `end` counts only if everything was taken. A stream that is gone takes everything.
    pub fn send(&mut self, stream: u32, bytes: &[u8], end: bool) -> usize {
        let Some(index) = self.sending(stream) else { return bytes.len() };
        let taken = self.capacity(stream).min(bytes.len());
        let all = taken == bytes.len();
        let end = end && all;
        if taken > 0 || end {
            write_data(stream, &bytes[..taken], end, &mut self.output);
        }
        // Not for a part, or an application that opens its window byte by byte would never tire us.
        self.earn(taken / 512 + if all { 2 } else { 0 });
        self.window -= taken as i32;
        let sender = &mut self.streams[index];
        sender.window -= taken as i32;
        sender.sent = end;
        requeue(&mut self.queue, &mut sender.wait, stream, taken, all);
        taken
    }

    /// Ends the request with fields after the body. `send` has to have taken all of it.
    pub fn trailers<'a>(&mut self, stream: u32, fields: impl IntoIterator<Item = (&'a [u8], &'a [u8])>) {
        if let Some(index) = self.sending(stream) {
            write_fields(&mut self.encoder, &mut self.output, stream, None, fields, true);
            self.streams[index].sent = true;
        }
    }

    /// Gives up a stream. What the application still sends on it is dropped.
    pub fn reset(&mut self, stream: u32, code: Code) {
        if let Some(index) = self.find(stream) {
            self.remove(index);
            write_reset(&mut self.output, stream, code);
        }
    }

    /// Reads what came from the application. After an error all streams are gone without a `reset`, and the output says why: send it
    /// and close the connection.
    pub fn receive(&mut self, bytes: &[u8], answers: &mut impl Answers) -> Result<(), Error> {
        if let Some(error) = self.failed {
            return Err(error);
        }
        // An application that does not read what we answer to its frames does not earn more of them.
        if self.output.is_empty() {
            self.earn(4);
        }
        let result = self.read(bytes, answers).map_err(|error| if self.greeted { error } else { NO_HTTP2 });
        // A connection that waits for its next request holds no buffer for a frame.
        if self.streams.is_empty() && self.partial.is_empty() {
            self.partial = Vec::new();
        }
        result.inspect_err(|&error| {
            self.streams.clear();
            self.queue.clear();
            write_goaway(&mut self.output, 0, error.code);
            self.failed = Some(error);
        })
    }

    /// The caller is done with this much of a body, so more of it may come. What is left of a complete answer needs no report.
    pub fn consumed(&mut self, stream: u32, bytes: usize) {
        if let Some(index) = self.find(stream) {
            let held = self.streams[index].credit.held(self.limits.stream_window);
            self.give_back(index, bytes.min(held as usize) as u32);
        }
    }

    /// The application has said that it speaks HTTP/2, and how many requests it takes.
    pub fn is_greeted(&self) -> bool {
        self.greeted
    }

    /// No request is open.
    pub fn is_idle(&self) -> bool {
        self.streams.is_empty()
    }

    /// No more requests can start here. Those that are open go on: close the connection when it `is_idle`.
    pub fn is_leaving(&self) -> bool {
        self.leaving || self.failed.is_some() || self.next > MAX_WINDOW
    }

    /// What has to go to the application. The caller takes out what it has sent.
    pub fn output(&mut self) -> &mut Vec<u8> {
        &mut self.output
    }

    fn find(&self, id: u32) -> Option<usize> {
        find(&self.streams, id, |stream| stream.id)
    }

    /// The place of a stream whose request is not complete.
    fn sending(&self, id: u32) -> Option<usize> {
        self.find(id).filter(|&index| !self.streams[index].sent)
    }

    /// Splits the input into frames. All but DATA are handled in one piece, in place if they came in one.
    fn read(&mut self, mut bytes: &[u8], answers: &mut impl Answers) -> Result<(), Error> {
        while !bytes.is_empty() {
            if self.body.left + self.body.padding > 0 {
                bytes = self.piece(bytes, answers);
            } else if self.partial.is_empty()
                && let Some((frame, rest)) = bytes.split_at_checked(needed(bytes)?)
            {
                self.frame(frame, answers)?;
                bytes = rest;
            } else if collect(&mut self.partial, &mut bytes)? {
                let mut frame = mem::take(&mut self.partial);
                self.frame(&frame, answers)?;
                frame.clear();
                self.partial = frame;
            }
        }
        Ok(())
    }

    /// Passes on what has come of a DATA frame and returns what follows it.
    fn piece<'a>(&mut self, bytes: &'a [u8], answers: &mut impl Answers) -> &'a [u8] {
        let (data, rest) = bytes.split_at(self.body.left.min(bytes.len()));
        self.body.left -= data.len();
        // The stream may be gone since the frame began. Its room was given back then.
        if let Some(index) = self.find(self.body.stream).filter(|_| !data.is_empty()) {
            let end = self.body.end && self.body.left == 0;
            answers.data(self.body.stream, data, end);
            if end {
                self.finish(index);
            }
        }
        let padding = self.body.padding.min(rest.len());
        self.body.padding -= padding;
        &rest[padding..]
    }

    fn frame(&mut self, frame: &[u8], answers: &mut impl Answers) -> Result<(), Error> {
        let (start, payload) = frame.split_at(HEAD);
        let (kind, flags) = (start[3], start[4]);
        let id = u32::from_be_bytes([start[5], start[6], start[7], start[8]]) & MAX_WINDOW;
        if !self.greeted {
            if kind != SETTINGS || flags & ACK != 0 {
                return Err(NO_HTTP2);
            }
            // If it gives no number of streams, there is no limit.
            (self.greeted, self.allowed) = (true, u32::MAX);
        }
        if let Some((stream, end)) = self.unfinished {
            if (kind, id) != (CONTINUATION, stream) {
                return Err(protocol("a frame inside of a header block"));
            }
            self.tire()?;
            return self.fragment(id, end, flags, payload, answers);
        }
        match (kind, id) {
            (DATA | HEADERS | PRIORITY | RST_STREAM, 0) | (SETTINGS | PING | GOAWAY, 1..) => Err(protocol("a frame on the wrong stream")),
            (DATA, _) => {
                let length = u32::from_be_bytes([0, start[0], start[1], start[2]]) as usize;
                let padding = payload.first().map_or(0, |&padding| usize::from(padding) + 1);
                self.data(id, flags & END_STREAM != 0, length, padding, answers)
            }
            (HEADERS, _) => self.fragment(id, flags & END_STREAM != 0, flags, header_block(id, flags, payload)?, answers),
            (RST_STREAM, _) => {
                let code = Code::of(u32::from_be_bytes(exact(payload)?));
                if let Some(index) = self.find(id) {
                    self.lose(index, code, answers);
                    return Ok(());
                }
                self.check_opened(id)?;
                self.tire()
            }
            (SETTINGS, _) if flags & ACK != 0 => {
                exact::<0>(payload)?;
                self.tire()
            }
            (SETTINGS, _) => self.settings(payload, answers),
            (PING, _) => {
                let data: [u8; 8] = exact(payload)?;
                if flags & ACK == 0 {
                    self.output.extend_from_slice(&head(8, PING, ACK, 0));
                    self.output.extend_from_slice(&data);
                }
                self.tire()
            }
            (GOAWAY, _) => {
                let &[a, b, c, d, ..] = payload.first_chunk::<8>().ok_or(error(Code::FrameSize, "GOAWAY that is too short"))?;
                let last = u32::from_be_bytes([a, b, c, d]) & MAX_WINDOW;
                self.leaving = true;
                let first = self.streams.partition_point(|stream| stream.id <= last);
                while first < self.streams.len() {
                    self.lose(first, Code::Refused, answers);
                }
                self.tire()
            }
            (WINDOW_UPDATE, _) => {
                let step = u32::from_be_bytes(exact(payload)?) & MAX_WINDOW;
                self.window_update(id, step as i32, answers)
            }
            (PUSH_PROMISE | CONTINUATION | PRIORITY_UPDATE, _) => Err(protocol("a frame that an application must not send here")),
            _ => self.tire(),
        }
    }

    /// The head of a DATA frame. `padding` includes the byte with its length.
    fn data(&mut self, id: u32, end: bool, length: usize, padding: usize, answers: &mut impl Answers) -> Result<(), Error> {
        let left = length.checked_sub(padding).ok_or(protocol("more padding than the frame has"))?;
        let size = length as u32;
        self.credit.open = self.credit.open.checked_sub(size).ok_or(error(Code::FlowControl, "more DATA than the connection allows"))?;
        if left == 0 && !end {
            self.tire()?;
        }
        self.body = Body { stream: id, left, padding: padding.saturating_sub(1), end };
        let Some(index) = self.find(id) else {
            // It was on the way when we gave up the stream. A visitor who leaves must not end the connection for the others.
            self.check_opened(id)?;
            self.credit.give_back(size, self.limits.connection_window, 0, &mut self.output);
            return Ok(());
        };
        let stream = &mut self.streams[index];
        let code = if size > stream.credit.open { Code::FlowControl } else { Code::Protocol };
        if code == Code::FlowControl || !stream.answered || !count(&mut stream.left, left, end) {
            self.credit.give_back(size, self.limits.connection_window, 0, &mut self.output);
            self.refuse(index, code, answers);
            return Ok(());
        }
        stream.credit.open -= size;
        self.give_back(index, padding as u32);
        if left == 0 && end {
            answers.data(id, &[], true);
            self.finish(index);
        }
        Ok(())
    }

    /// A header block or a part of it.
    fn fragment(&mut self, id: u32, end: bool, flags: u8, part: &[u8], answers: &mut impl Answers) -> Result<(), Error> {
        if self.unfinished.is_none() && flags & END_HEADERS != 0 {
            return self.fields(id, end, part, answers);
        }
        let block = gather(&mut self.block, part, flags, self.limits.fields)?;
        self.unfinished = block.is_none().then_some((id, end));
        block.map_or(Ok(()), |block| self.fields(id, end, &block, answers))
    }

    /// The head of an answer, or the fields after its body.
    fn fields(&mut self, id: u32, end: bool, block: &[u8], answers: &mut impl Answers) -> Result<(), Error> {
        self.check_opened(id)?;
        // Also for a stream that is gone: later blocks build on this one.
        let fields = self.decoder.decode(block, self.limits.fields as usize);
        let fields = fields.map_err(|Invalid(reason)| error(Code::Compression, reason))?;
        let Some(index) = self.find(id) else { return self.tire() };
        let Some(mut fields) = fields else {
            self.refuse(index, Code::EnhanceYourCalm, answers);
            return Ok(());
        };
        fields.trim();
        let stream = &mut self.streams[index];
        if stream.answered {
            if end && count(&mut stream.left, 0, true) && check_trailers(&fields).is_ok() {
                answers.trailers(id, fields);
                self.finish(index);
                return Ok(());
            }
        } else if let Ok((status, length)) = check_answer(&mut fields) {
            // There is no 101 in HTTP/2.
            if status < 200 && status != 101 && !end {
                answers.informational(id, status, fields);
                return self.tire();
            }
            stream.left = if stream.bodiless || matches!(status, 204 | 304) { Some(0) } else { length };
            if status >= 200 && (!end || count(&mut stream.left, 0, true)) {
                stream.answered = true;
                answers.head(id, status, fields, end);
                if end {
                    self.finish(index);
                }
                return Ok(());
            }
        }
        self.refuse(index, Code::Protocol, answers);
        Ok(())
    }

    fn settings(&mut self, payload: &[u8], answers: &mut impl Answers) -> Result<(), Error> {
        let first_window = read_settings(payload, self.first_window, &mut self.encoder, |name, value| {
            match (name, value) {
                (MAX_CONCURRENT_STREAMS, _) => self.allowed = value,
                (ENABLE_PUSH, 1) => return Err(protocol("an application that wants to push")),
                _ => {}
            }
            Ok(())
        })?;
        // Only the last value counts, or one frame could go through all streams thousands of times.
        let change = first_window - self.first_window;
        self.first_window = first_window;
        for stream in &mut self.streams {
            stream.window = widen(stream.window, change)?;
        }
        self.output.extend_from_slice(&head(0, SETTINGS, ACK, 0));
        self.wake(answers);
        self.tire()
    }

    fn window_update(&mut self, id: u32, step: i32, answers: &mut impl Answers) -> Result<(), Error> {
        if id == 0 {
            if step == 0 {
                return Err(protocol("WINDOW_UPDATE with nothing in it"));
            }
            self.window = widen(self.window, step)?;
            self.wake(answers);
        } else if let Some(index) = self.find(id) {
            match widen(self.streams[index].window, step) {
                Ok(window) if step > 0 => {
                    self.streams[index].window = window;
                    self.tell(index, answers);
                }
                Ok(_) => self.refuse(index, Code::Protocol, answers),
                Err(error) => self.refuse(index, error.code, answers),
            }
        } else {
            self.check_opened(id)?;
        }
        self.tire()
    }

    fn wake(&mut self, answers: &mut impl Answers) {
        for place in 0..self.queue.len() {
            if let Some(index) = self.find(self.queue[place]) {
                self.tell(index, answers);
            }
        }
    }

    fn tell(&mut self, index: usize, answers: &mut impl Answers) {
        let stream = &mut self.streams[index];
        if stream.wait.ends(stream.window.min(self.window)) {
            answers.writable(stream.id);
        }
    }

    fn check_opened(&self, id: u32) -> Result<(), Error> {
        if id.is_multiple_of(2) || id >= self.next {
            return Err(protocol("a frame on a stream that was never opened"));
        }
        Ok(())
    }

    /// Takes a frame that is of no use for a request or an answer. A flood of them ends the connection.
    fn tire(&mut self) -> Result<(), Error> {
        self.patience = self.patience.checked_sub(1).ok_or(error(Code::EnhanceYourCalm, "too many frames without use"))?;
        Ok(())
    }

    fn earn(&mut self, patience: usize) {
        self.patience = (self.patience + patience).min(MAX_PATIENCE);
    }

    /// The answer is complete. The application needs no more of the request.
    fn finish(&mut self, index: usize) {
        let Stream { id, sent, .. } = self.remove(index);
        if !sent {
            write_reset(&mut self.output, id, Code::NoError);
        }
    }

    /// Ends a stream because the application broke a rule.
    fn refuse(&mut self, index: usize, code: Code, answers: &mut impl Answers) {
        let id = self.remove(index).id;
        write_reset(&mut self.output, id, code);
        answers.reset(id, code);
    }

    /// The application has ended a stream before its answer was complete.
    fn lose(&mut self, index: usize, code: Code, answers: &mut impl Answers) {
        let Stream { id, answered, .. } = self.remove(index);
        if code == Code::Refused && !answered {
            answers.refused(id);
        } else {
            answers.reset(id, code);
        }
    }

    fn remove(&mut self, index: usize) -> Stream {
        let stream = self.streams.remove(index);
        // The room that its body took would be lost for the others.
        let held = stream.credit.held(self.limits.stream_window);
        self.credit.give_back(held, self.limits.connection_window, 0, &mut self.output);
        if stream.wait != Wait::No {
            self.queue.retain(|&id| id != stream.id);
        }
        stream
    }

    fn give_back(&mut self, index: usize, bytes: u32) {
        let Stream { id, credit, .. } = &mut self.streams[index];
        credit.give_back(bytes, self.limits.stream_window, *id, &mut self.output);
        self.credit.give_back(bytes, self.limits.connection_window, 0, &mut self.output);
    }
}

#[cfg(test)]
mod tests {
    use super::super::connection::tests::{Log, frame, setting, show, window_update};
    use super::*;

    type Field = (&'static [u8], &'static [u8]);

    const LIMITS: Limits = Limits { streams: 10, stream_window: 0, connection_window: 100_000, fields: 4096, extended_connect: false };
    const NONE: [Field; 0] = [];
    const DONE: [Field; 1] = [(b"grpc-status", b"0")];

    impl Answers for Log {
        fn informational(&mut self, stream: u32, status: u16, fields: Fields) {
            self.0.push(format!("informational {stream} {status} [{}]", show(&fields)));
        }
        fn head(&mut self, stream: u32, status: u16, fields: Fields, end: bool) {
            self.0.push(format!("head {stream} {status} {end} [{}]", show(&fields)));
        }
        fn data(&mut self, stream: u32, bytes: &[u8], end: bool) {
            Handler::data(self, stream, bytes, end);
        }
        fn trailers(&mut self, stream: u32, fields: Fields) {
            Handler::trailers(self, stream, fields);
        }
        fn reset(&mut self, stream: u32, code: Code) {
            self.0.push(format!("reset {stream} {code:?}"));
        }
        fn refused(&mut self, stream: u32) {
            self.0.push(format!("refused {stream}"));
        }
        fn writable(&mut self, stream: u32) {
            Handler::writable(self, stream);
        }
    }

    fn request(method: &'static str) -> [Field; 4] {
        [(b":method", method.as_bytes()), (b":scheme", b"http"), (b":authority", b"app"), (b":path", b"/")]
    }

    /// Both sides, and what each of them has seen.
    struct Pair {
        client: Client,
        server: Connection,
        answers: Log,
        requests: Log,
        size: usize,
    }

    /// Runs a test with all bytes in small and in large pieces.
    fn each(test: impl Fn(&mut Pair)) {
        for size in [1, 7, 1000] {
            let server = Connection::new(Limits { connection_window: 10_000_000, ..LIMITS });
            test(&mut Pair { client: Client::new(LIMITS), server, answers: Log::default(), requests: Log::default(), size });
        }
    }

    impl Pair {
        /// Carries everything to the other side until nobody has more to say. Returns what the server saw, and what the client saw.
        fn carry(&mut self) -> (Vec<String>, Vec<String>) {
            loop {
                let (up, down) = (mem::take(self.client.output()), mem::take(self.server.output()));
                if up.is_empty() && down.is_empty() {
                    return (mem::take(&mut self.requests.0), mem::take(&mut self.answers.0));
                }
                up.chunks(self.size).for_each(|piece| self.server.receive(piece, &mut self.requests).unwrap());
                down.chunks(self.size).for_each(|piece| self.client.receive(piece, &mut self.answers).unwrap());
            }
        }
    }

    #[test]
    fn a_request_and_its_answer() {
        each(|pair| {
            assert_eq!(pair.client.request(request("POST"), false), Some(1));
            assert_eq!(pair.client.send(1, b"question", false), 8);
            pair.client.trailers(1, [(&b"Sum"[..], &b"7"[..])]);
            assert_eq!(pair.carry().0, ["request 1 POST None false", "data 1 question", "trailers 1 sum=7"]);
            pair.server.informational(1, 103, [(&b"link"[..], &b"x"[..])]);
            pair.server.respond(1, 200, [(&b"content-type"[..], &b"application/grpc"[..])], false);
            pair.server.send(1, b"answer", false);
            pair.server.trailers(1, DONE);
            let answer = ["informational 1 103 [link=x]", "head 1 200 false [content-type=application/grpc]"];
            assert_eq!(pair.carry().1, [&answer[..], &["data 1 answer", "trailers 1 grpc-status=0"]].concat());
            assert!(pair.client.is_idle() && pair.server.is_idle() && !pair.client.is_leaving());
        });
    }

    #[test]
    fn both_directions_at_once() {
        each(|pair| {
            pair.client.request(request("POST"), false);
            pair.carry();
            pair.server.respond(1, 200, NONE, false);
            assert_eq!(pair.carry().1, ["head 1 200 false []"]);
            for word in ["one", "two"] {
                pair.client.send(1, word.as_bytes(), false);
                pair.server.send(1, word.as_bytes(), false);
                assert_eq!(pair.carry(), (vec![format!("data 1 {word}")], vec![format!("data 1 {word}")]));
            }
            pair.server.trailers(1, DONE);
            assert_eq!(pair.carry(), (vec![], vec!["trailers 1 grpc-status=0".into()]));
            assert!(pair.client.is_idle());
            assert_eq!(pair.client.send(1, b"late", true), 4);
            assert!(pair.client.output().is_empty());
        });
    }

    #[test]
    fn windows() {
        let body = [b'x'; 100_000];
        each(|pair| {
            pair.client.request(request("POST"), false);
            assert_eq!((pair.client.send(1, &body, true), pair.client.capacity(1)), (65_535, 0));
            assert_eq!(pair.carry().1, [""; 0]);
            pair.server.consumed(1, 65_535);
            assert_eq!(pair.carry().1, ["writable 1"]);
            assert_eq!(pair.client.send(1, &body[65_535..], true), 34_465);
            assert!(pair.carry().0[0].ends_with("x end"));

            pair.server.respond(1, 200, NONE, false);
            assert_eq!(pair.server.send(1, &body, true), 65_535);
            pair.carry();
            pair.client.consumed(1, 65_535);
            assert_eq!(pair.carry().0, ["writable 1"]);
            assert_eq!(pair.server.send(1, &body[65_535..], true), 34_465);
            assert_eq!(pair.carry().1, [format!("data 1 {} end", "x".repeat(34_465))]);
            assert!(pair.client.is_idle());
        });
    }

    #[test]
    fn resets_from_each_side_and_a_shutdown() {
        each(|pair| {
            for _ in 0..4 {
                pair.client.request(request("POST"), false);
            }
            pair.carry();
            pair.client.reset(1, Code::Cancel);
            pair.server.reset(3, Code::Refused);
            pair.server.respond(5, 200, NONE, false);
            pair.server.reset(5, Code::Refused);
            let answers = ["refused 3", "head 5 200 false []", "reset 5 Refused"];
            assert_eq!(pair.carry(), (vec!["reset 1".into()], answers.map(String::from).to_vec()));
            pair.server.shutdown();
            pair.carry();
            assert!(pair.client.is_leaving() && !pair.client.is_idle());
            assert_eq!(pair.client.request(request("GET"), true), None);
            pair.server.respond(7, 200, NONE, true);
            assert_eq!(pair.carry().1, ["head 7 200 true []"]);
            assert!(pair.client.is_idle() && pair.server.is_finished());
        });
    }

    /// A header block that leaves nothing in the table.
    fn block(fields: &[(&str, &str)]) -> Vec<u8> {
        let field =
            |(name, value): &(&str, &str)| [&[0, name.len() as u8][..], name.as_bytes(), &[value.len() as u8], value.as_bytes()].concat();
        fields.iter().flat_map(field).collect()
    }

    fn answer(stream: u32, flags: u8, status: &str, more: &[(&str, &str)]) -> Vec<u8> {
        frame(HEADERS, END_HEADERS | flags, stream, &block(&[&[(":status", status)], more].concat()))
    }

    /// A client with a GET on stream 1 and an unfinished POST on stream 3.
    fn started() -> (Client, Log) {
        let mut client = Client::new(LIMITS);
        client.receive(&frame(SETTINGS, 0, 0, &[]), &mut Log::default()).unwrap();
        client.request(request("GET"), true);
        client.request(request("POST"), false);
        client.output().clear();
        (client, Log::default())
    }

    /// What comes of these frames, which is the same in pieces of every size: the result, what the caller sees, and the output.
    fn after(frames: &[u8]) -> (Result<(), Error>, Vec<String>, Vec<u8>) {
        let [first, second, third] = [1, 7, 1000].map(|size| {
            let (mut client, mut log) = started();
            let result = frames.chunks(size).try_for_each(|piece| client.receive(piece, &mut log));
            (result, log.0, mem::take(client.output()))
        });
        assert!(first == second && second == third);
        first
    }

    #[test]
    fn a_fault_of_one_stream_ends_only_this_one() {
        let data = |flags, text: &str| frame(DATA, flags, 1, text.as_bytes());
        let ok = |more| answer(1, 0, "200", more);
        let trailers = |flags, fields| frame(HEADERS, END_HEADERS | flags, 1, &block(fields));
        let long = "x".repeat(100);
        let large = block(&[&[(":status", "200")][..], &[("a", &long[..]); 40]].concat());
        let faults = [
            (answer(1, 0, "20", &[]), Code::Protocol),
            (answer(1, 0, "2x0", &[]), Code::Protocol),
            (answer(1, 0, "101", &[]), Code::Protocol),
            (answer(1, END_STREAM, "103", &[]), Code::Protocol),
            (trailers(0, &[("a", "b")]), Code::Protocol),
            (ok(&[(":status", "200")]), Code::Protocol),
            (ok(&[(":path", "/")]), Code::Protocol),
            (ok(&[("Name", "b")]), Code::Protocol),
            (ok(&[("a", "b\r\nc: d")]), Code::Protocol),
            (ok(&[("connection", "close")]), Code::Protocol),
            (ok(&[("transfer-encoding", "chunked")]), Code::Protocol),
            (ok(&[("content-length", "1"), ("content-length", "2")]), Code::Protocol),
            (answer(1, END_STREAM, "200", &[("content-length", "5")]), Code::Protocol),
            ([ok(&[("content-length", "2")]), data(0, "abc")].concat(), Code::Protocol),
            ([ok(&[("content-length", "5")]), data(END_STREAM, "abc")].concat(), Code::Protocol),
            ([ok(&[("content-length", "5")]), trailers(END_STREAM, &[("a", "b")])].concat(), Code::Protocol),
            (data(END_STREAM, "abc"), Code::Protocol),
            ([ok(&[]), trailers(0, &[("a", "b")])].concat(), Code::Protocol),
            ([ok(&[]), trailers(END_STREAM, &[(":status", "200")])].concat(), Code::Protocol),
            ([ok(&[]), data(0, &"x".repeat(MAX_FRAME)).repeat(4)].concat(), Code::FlowControl),
            (window_update(1, 0), Code::Protocol),
            (window_update(1, MAX_WINDOW), Code::FlowControl),
            (frame(HEADERS, END_HEADERS, 1, &large), Code::EnhanceYourCalm),
            ([frame(HEADERS, 0, 1, &large[..9]), frame(CONTINUATION, END_HEADERS, 1, &large[9..])].concat(), Code::EnhanceYourCalm),
        ];
        for (place, (frames, code)) in faults.into_iter().enumerate() {
            let (result, log, output) = after(&[frames, answer(3, END_STREAM, "200", &[])].concat());
            assert_eq!((result, log.last().unwrap().as_str()), (Ok(()), "head 3 200 true []"), "{place}");
            assert_eq!(log[log.len() - 2], format!("reset 1 {code:?}"), "{place}");
            let reset = frame(RST_STREAM, 0, 1, &(code as u32).to_be_bytes());
            assert!(output.windows(reset.len()).any(|part| part == reset), "{place}");
        }
    }

    #[test]
    fn a_fault_of_the_connection_ends_all() {
        let page = |stream| frame(DATA, 0, stream, &[b'x'; MAX_FRAME]);
        let bodies = [answer(1, 0, "200", &[]), answer(3, 0, "200", &[]), page(1).repeat(3), page(3).repeat(4)];
        let faults = [
            (frame(PUSH_PROMISE, END_HEADERS, 1, &[0, 0, 0, 2]), Code::Protocol),
            (setting(ENABLE_PUSH, 1), Code::Protocol),
            (answer(5, 0, "200", &[]), Code::Protocol),
            (page(2), Code::Protocol),
            (window_update(0, 0), Code::Protocol),
            (window_update(0, MAX_WINDOW), Code::FlowControl),
            (bodies.concat(), Code::FlowControl),
            ([frame(HEADERS, 0, 1, &[]), frame(PING, 0, 0, &[0; 8])].concat(), Code::Protocol),
            ([frame(HEADERS, 0, 1, &[0; MAX_FRAME]), frame(CONTINUATION, 0, 1, &[0])].concat(), Code::EnhanceYourCalm),
        ];
        for (place, (frames, code)) in faults.into_iter().enumerate() {
            let (result, log, output) = after(&frames);
            assert_eq!(result.unwrap_err().code, code, "{place}");
            assert!(!log.iter().any(|line| line.starts_with("reset")), "{place}");
            assert!(output.ends_with(&frame(GOAWAY, 0, 0, &[0, 0, 0, 0, 0, 0, 0, code as u8])), "{place}");
        }
        let mut client = Client::new(LIMITS);
        assert_eq!(client.receive(b"HTTP/1.1 400 Bad Request\r\n\r\n", &mut Log::default()), Err(NO_HTTP2));
        assert_eq!((client.request(request("GET"), true), client.is_leaving()), (None, true));
    }

    #[test]
    fn floods() {
        let ping = frame(PING, 0, 0, &[0; 8]);
        let reset = frame(RST_STREAM, 0, 1, &[0; 4]);
        for (first, again) in [
            (vec![], ping.clone()),
            (vec![], frame(SETTINGS, 0, 0, &[])),
            (vec![], window_update(3, 1)),
            (vec![], answer(1, 0, "103", &[])),
            (vec![], frame(99, 0, 0, &[])),
            (answer(1, 0, "200", &[]), frame(DATA, 0, 1, &[])),
            (reset.clone(), reset),
        ] {
            let (mut client, mut log) = started();
            let result = client.receive(&[first, again.repeat(2000)].concat(), &mut log);
            assert_eq!(result.unwrap_err().code, Code::EnhanceYourCalm);
            assert!(client.output().len() < 20_000);
        }
        // However slowly it asks, if it does not read our answers.
        let (mut client, mut log) = started();
        let result = ping.repeat(2000).chunks(1).try_for_each(|piece| client.receive(piece, &mut log));
        assert_eq!(result.unwrap_err().code, Code::EnhanceYourCalm);
    }

    #[test]
    fn what_comes_after_our_reset() {
        let (mut client, mut log) = started();
        client.reset(1, Code::Cancel);
        client.output().clear();
        // The head adds a field to the table, and the other answer uses it.
        let late = [frame(HEADERS, END_HEADERS, 1, b"\x88\x40\x01a\x01b"), frame(DATA, 0, 1, &[0; MAX_FRAME]).repeat(4)].concat();
        client.receive(&late, &mut log).unwrap();
        assert_eq!(*client.output(), window_update(0, 4 * MAX_FRAME as u32));
        client.receive(&[window_update(1, 1), frame(RST_STREAM, 0, 1, &[0; 4])].concat(), &mut log).unwrap();
        client.receive(&frame(HEADERS, END_HEADERS | END_STREAM, 3, b"\x88\xbe"), &mut log).unwrap();
        assert_eq!(log.0, ["head 3 200 true [a=b]"]);
    }

    #[test]
    fn tiny_windows() {
        let (mut client, mut log) = started();
        let mut receive = |client: &mut Client, bytes: Vec<u8>| {
            client.receive(&bytes, &mut log).unwrap();
            log.0.drain(..).count()
        };
        receive(&mut client, setting(INITIAL_WINDOW_SIZE, 10));
        assert_eq!(client.send(3, b"twelve bytes", true), 10);
        assert_eq!(receive(&mut client, window_update(3, 1)), 1);
        assert_eq!(client.send(3, b"es", true), 1);
        // Now 10 bytes are too many.
        assert_eq!(receive(&mut client, setting(INITIAL_WINDOW_SIZE, 0)), 0);
        assert_eq!(receive(&mut client, window_update(3, 10)), 0);
        assert_eq!(receive(&mut client, window_update(3, 1)), 1);
        assert_eq!(client.send(3, b"s", true), 1);
        assert!(client.output().ends_with(&frame(DATA, END_STREAM, 3, b"s")));
    }

    #[test]
    fn room_for_requests() {
        let (mut client, mut log) = (Client::new(Limits { streams: 1000, ..LIMITS }), Log::default());
        assert_eq!(client.room(), 100);
        client.receive(&frame(SETTINGS, 0, 0, &[]), &mut log).unwrap();
        assert_eq!(client.room(), 1000);
        client.receive(&setting(MAX_CONCURRENT_STREAMS, 1), &mut log).unwrap();
        assert_eq!(client.request(request("GET"), true), Some(1));
        assert_eq!(client.request(request("GET"), true), None);
        client.receive(&answer(1, END_STREAM, "200", &[]), &mut log).unwrap();
        client.next = MAX_WINDOW;
        assert_eq!((client.request(request("GET"), true), client.is_leaving()), (Some(MAX_WINDOW), true));

        let goaway = frame(GOAWAY, 0, 0, &[0, 0, 0, 1, 0, 0, 0, 0]);
        let (_, log, _) = after(&[goaway, answer(1, END_STREAM, "200", &[])].concat());
        assert_eq!(log, ["refused 3", "head 1 200 true []"]);
    }

    #[test]
    fn answers_that_are_allowed() {
        let (mut client, mut log) = started();
        client.request(request("HEAD"), true);
        let length = [("content-length", "9")];
        client.receive(&answer(5, END_STREAM, "200", &length), &mut log).unwrap();
        client.receive(&answer(1, END_STREAM, "304", &length), &mut log).unwrap();
        // gRPC lets a message end with a space, HTTP/2 does not.
        client.receive(&answer(3, END_STREAM, "200", &[("grpc-message", "no user: ")]), &mut log).unwrap();
        let heads = ["head 5 200 true [content-length=9]", "head 1 304 true [content-length=9]", "head 3 200 true [grpc-message=no user:]"];
        assert_eq!(log.0, heads);
    }
}
