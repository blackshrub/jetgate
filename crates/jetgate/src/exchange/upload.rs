//! Takes in the body of a request, and brings it to an application.
use super::{ANSWER_HEAD, Client, Plan, beside, fault, fault::Fault, fault_of_client, first_words, hints, script};
use crate::{
    http::{self, Body, Head},
    part::{Part, Pieces, Text},
    runtime::here,
    socket::{Either, Socket, first_of},
    spool::{self, LOOK, Spool, Weight},
};
use std::{
    future::ready,
    io::{self, ErrorKind, Write},
    mem,
    pin::pin,
    time::Duration,
};

/// Without a file, a body is held up to this size if somebody needs it as a whole.
pub const MOST_HELD: u64 = 64 << 20;
/// A body up to this size is one piece of memory, and leaves together with the head of its request.
const TOGETHER: usize = 128 * 1024;

/// The part of a body that did not fit into memory.
pub struct Filed {
    spool: Spool,
    size: u64,
    looked: u64,
    /// What came after it when the disk had no more room.
    after: Pieces,
}

impl Filed {
    async fn write(&mut self, part: Part) -> Option<(io::Error, Part)> {
        if self.size >= self.looked {
            self.looked = self.size + LOOK;
            if let Err(e) = self.spool.has_room() {
                return Some((e, part));
            }
        }
        let (count, trouble) = self.spool.write(part, self.size).await;
        self.size += count;
        trouble
    }
}

/// How an application finds the end of a body that is still coming.
#[derive(Clone, Copy)]
pub enum Framing {
    /// It knows the length.
    Plain,
    Chunks,
    /// Those of the request with this number.
    Records(u16),
}

impl Framing {
    pub fn of(body: Body) -> Self {
        if body == Body::Chunked { Self::Chunks } else { Self::Plain }
    }

    /// Puts around a piece what belongs there.
    fn frame(self, part: Part) -> Part {
        let mut text = Text::new();
        match self {
            Self::Plain => return part,
            Self::Chunks => {
                let _ = write!(text, "{:x}\r\n", part.len());
                [&part[..], b"\r\n"].iter().for_each(|part| text.extend_from_slice(part));
            }
            Self::Records(number) => script::write_body(number, &part, &mut text),
        }
        text.into()
    }

    /// What follows the last piece.
    fn end(self) -> Part {
        match self {
            Self::Plain => Part::EMPTY,
            Self::Chunks => Part::fixed(b"0\r\n\r\n"),
            Self::Records(number) => {
                let mut text = Text::new();
                text.extend_from_slice(&fastcgi::body_end(number));
                text.into()
            }
        }
    }
}

impl Plan<'_> {
    /// How much of the body is here.
    pub fn has_come(&self) -> u64 {
        let filed = self.filed.as_ref().map_or(0, |filed| filed.size + filed.after.size() as u64);
        (self.held.len() + self.more.size()) as u64 + filed
    }

    /// Whether the body can leave together with the head.
    pub fn is_together(&self) -> bool {
        self.held.len() <= TOGETHER && self.body == Body::Length(self.held.len() as u64)
    }

    /// The start of the body as far as it is here, up to this size, for somebody who only reads it.
    pub async fn start_of_body(&self, most: usize) -> io::Result<Vec<u8>> {
        let mut start = Vec::new();
        let mut add = |piece: &[u8]| {
            start.extend_from_slice(&piece[..piece.len().min(most - start.len())]);
            start.len() < most
        };
        let mut goes_on = add(&self.held) && self.more.iter().all(&mut add);
        if let Some(filed) = &self.filed {
            let mut at = 0;
            while goes_on && at < filed.size {
                let part = filed.spool.read(at..filed.size).await?;
                if part.is_empty() {
                    return Err(ErrorKind::UnexpectedEof.into());
                }
                at += part.len() as u64;
                goes_on = add(&part);
            }
            let _ = goes_on && filed.after.iter().all(&mut add);
        }
        Ok(start)
    }

    /// Keeps a part of the body in memory, behind what is here already.
    pub fn keep(&mut self, part: Part, length: Option<u64>) {
        self.weight.add(part.len());
        if let Some(filed) = &mut self.filed {
            return filed.after.add(part);
        }
        if !self.more.is_empty() || self.held.len() + part.len() > TOGETHER {
            return self.more.add(part);
        }
        if self.held.is_empty() {
            // Others need the buffer that it came in while this visitor sends the rest.
            let mut text = Text::new();
            text.reserve(length.map_or(part.len(), |length| length.min(TOGETHER as u64) as usize));
            text.extend_from_slice(&part);
            self.held = text.into();
        } else {
            self.held.append(&part);
        }
    }
}

/// How much of a body is held.
pub struct Hold {
    pub most: u64,
    /// What is more than this goes into a file.
    pub memory: u64,
    /// The most without a file.
    pub otherwise: u64,
    /// A browser has packed it, and what is held is what was in there.
    pub packed: Option<grpcweb::Request>,
}

/// Takes in a body before it goes anywhere. Returns whether all of it is here, or the status if it does not come as it should. What is
/// missing still comes from the visitor.
pub async fn hold_body(client: &mut Client<'_>, plan: &mut Plan<'_>, hold: Hold) -> io::Result<Result<bool, u16>> {
    let held = take_in(client, plan, hold).await?;
    // Some of it is gone then, so nobody else can have it.
    plan.is_spent |= held.is_err();
    Ok(held)
}

async fn take_in(client: &mut Client<'_>, plan: &mut Plan<'_>, mut hold: Hold) -> io::Result<Result<bool, u16>> {
    let settings = plan.settings();
    let length = if let Body::Length(length) = plan.body { Some(length) } else { None };
    let mut size = plan.has_come();
    let mut is_whole = length == Some(size);
    while !is_whole && size <= hold.most {
        let part = match plan.crawl.next(client, settings.times.body).await {
            Ok(part) => part,
            Err(e) => return fault_of_client(e).map(Err),
        };
        size += part.len() as u64;
        plan.known.body = size;
        if settings.upload > 0 && size > settings.upload {
            return Ok(Err(413));
        }
        is_whole = part.is_empty() || length == Some(size);
        let part = match &mut hold.packed {
            Some(packed) => {
                let mut out = Text::new();
                if packed.read(&part, &mut out).is_err() {
                    return Ok(Err(400));
                }
                out.into()
            }
            None => part,
        };
        let fits = plan.filed.is_none() && size <= hold.memory && !Weight::is_too_much();
        let part = if fits {
            part
        } else if hold.most <= hold.memory {
            // The others hold too much already, and nobody wants a file for so little.
            hold.most = hold.otherwise;
            part
        } else {
            match file(plan, part).await {
                None => continue,
                Some((error, rest)) => {
                    fault::say(spool::trouble(&plan.known.setup.live.temporary, &error), &plan.known);
                    hold.most = hold.otherwise;
                    hold.memory = hold.most;
                    rest
                }
            }
        };
        if is_whole && plan.has_come() == 0 {
            plan.held = part;
        } else {
            plan.keep(part, length);
        }
    }
    if is_whole {
        if hold.packed.is_some_and(|packed| packed.end().is_err()) {
            return Ok(Err(400));
        }
        plan.body = Body::Length(plan.has_come());
    }
    Ok(Ok(is_whole))
}

/// Puts a part of the body into the file. Returns what does not get into it.
async fn file(plan: &mut Plan<'_>, part: Part) -> Option<(io::Error, Part)> {
    if plan.filed.is_none() {
        match Spool::new(&plan.known.setup.live.temporary).await {
            Ok(spool) => plan.filed = Some(Box::new(Filed { spool, size: 0, looked: 0, after: Pieces::default() })),
            Err(e) => return Some((e, part)),
        }
    }
    plan.filed.as_mut()?.write(part).await
}

/// What is here of a body, piece by piece.
pub struct Kept {
    first: Part,
    more: Pieces,
    filed: Option<Box<Filed>>,
    /// How much of the file has been read.
    at: u64,
    _weight: Weight,
}

impl Kept {
    pub fn of(plan: &mut Plan<'_>) -> Self {
        let (first, weight) = (mem::replace(&mut plan.held, Part::EMPTY), mem::take(&mut plan.weight));
        Self { first, more: mem::take(&mut plan.more), filed: plan.filed.take(), at: 0, _weight: weight }
    }

    /// The next piece, or an empty one at the end.
    pub async fn next(&mut self) -> io::Result<Part> {
        if !self.first.is_empty() {
            return Ok(mem::replace(&mut self.first, Part::EMPTY));
        }
        if let Some(next) = self.more.next() {
            return Ok(next);
        }
        let Some(filed) = &mut self.filed else { return Ok(Part::EMPTY) };
        if self.at < filed.size {
            let part = filed.spool.read(self.at..filed.size).await?;
            self.at += part.len() as u64;
            return Ok(part);
        }
        Ok(filed.after.next().unwrap_or(Part::EMPTY))
    }
}

/// What has become of the part of a body that is here.
enum Held {
    Sent,
    /// The answer came before that.
    Answered(io::Result<Part>),
    /// The application has closed the connection, and may have said why.
    Refused,
}

/// A 1xx response can arrive between any two parts of the upload, even in pieces itself.
struct Early {
    http: bool,
    part: Part,
}

impl Early {
    /// Return a final answer to the regular reader. Keep sending the body after an interim one.
    fn read(&mut self, client: &Client<'_>, plan: &Plan<'_>, link: &Socket, answer: io::Result<Part>) -> Option<io::Result<Part>> {
        let more = match answer {
            Ok(more) if self.http && !more.is_empty() => more,
            other => return Some(other),
        };
        let result = self.received(more, |head| hints::hand_on(client, &plan.known, head));
        if result.is_none() {
            link.confirm();
        }
        result.map(Ok)
    }

    #[inline(never)]
    fn received(&mut self, more: Part, mut interim: impl FnMut(&[u8])) -> Option<Part> {
        if self.part.is_empty() {
            self.part = more;
        } else {
            self.part.append(&more);
        }
        while !self.part.is_empty() {
            let mut fields = http::Fields::new();
            match http::response(&self.part, false, &mut fields) {
                Head::Ok(r) if r.status < 200 && r.status != 101 => {
                    interim(&self.part[..r.head_len]);
                    self.part.skip(r.head_len);
                }
                Head::Partial if self.part.len() < ANSWER_HEAD && self.part.get(9).is_none_or(|&digit| digit == b'1') => break,
                _ => return Some(mem::replace(&mut self.part, Part::EMPTY)),
            }
        }
        None
    }

    async fn finish(self, client: &mut Client<'_>, link: &Socket, time: Duration) -> io::Result<Result<Part, Fault>> {
        if self.part.is_empty() {
            return first_words(client, link, time).await;
        }
        here().limit(time);
        Ok(Ok(self.part))
    }
}

async fn send_held(client: &Client<'_>, plan: &mut Plan<'_>, link: &Socket, framing: Framing, early: &mut Early) -> io::Result<Held> {
    let time = plan.settings().times.app_send;
    let mut kept = Kept::of(plan);
    let mut part = kept.next().await?;
    while !part.is_empty() {
        beside::collect(plan, &part);
        here().limit(time);
        if link.send(framing.frame(part), false).await.is_err() {
            return Ok(Held::Refused);
        }
        // The next piece is read while the last one leaves.
        part = kept.next().await?;
        if !part.is_empty()
            && let Either::First(answer) = first_of(pin!(link.receive()), pin!(ready(()))).await
            && let Some(answer) = early.read(client, plan, link, answer)
        {
            return Ok(Held::Answered(answer));
        }
    }
    Ok(Held::Sent)
}

/// Passes on a body while it comes in. Returns the start of the answer, which may come before the body has ended, or what has gone wrong.
pub async fn send_body(
    client: &mut Client<'_>,
    plan: &mut Plan<'_>,
    link: &Socket,
    framing: Framing,
    http: bool,
) -> io::Result<Result<Part, Fault>> {
    let settings = plan.settings();
    let times = &settings.times;
    plan.is_spent = true;
    let mut early = Early { http, part: Part::EMPTY };
    match send_held(client, plan, link, framing, &mut early).await? {
        Held::Sent => {}
        Held::Answered(answer) => return Ok(answer.map_err(|e| Fault::silent(&e, times.answer))),
        Held::Refused => return early.finish(client, link, times.answer).await,
    }
    loop {
        here().limit(times.body);
        let from = here().now();
        // An interim answer does not start another period of waiting for the client.
        let part = loop {
            let came = first_of(pin!(link.receive()), pin!(client.body())).await;
            match came {
                Either::First(Err(e)) if e.kind() == ErrorKind::TimedOut => return Ok(Err(Fault::of_client(408))),
                Either::First(answer) => {
                    if let Some(answer) = early.read(client, plan, link, answer) {
                        return Ok(answer.map_err(|e| Fault::silent(&e, times.answer)));
                    }
                }
                Either::Second(Ok(part)) => break part,
                Either::Second(Err(e)) => return Ok(Err(Fault::of_client(fault_of_client(e)?))),
            }
        };
        // A site that holds nothing may have a body that is never meant to end.
        if settings.hold_requests != Some(0) && plan.crawl.note(from, part.len(), times.body).is_err() {
            return Ok(Err(Fault::of_client(408)));
        }
        plan.known.body += part.len() as u64;
        // A slow visitor says nothing about how fast the application is.
        plan.known.reply.restart();
        if settings.upload > 0 && plan.known.body > settings.upload {
            return Ok(Err(Fault::of_client(413)));
        }
        beside::collect(plan, &part);
        let is_over = part.is_empty();
        let part = if is_over { framing.end() } else { framing.frame(part) };
        here().limit(times.app_send);
        // An application that has closed the connection may have said why.
        let has_left = is_over && part.is_empty() || link.send(part, false).await.is_ok();
        plan.is_sent = has_left && is_over;
        if !has_left || is_over {
            return early.finish(client, link, times.answer).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_interim_head_can_end_in_the_part_that_begins_the_final_answer() {
        const HINTS: &[u8] = b"HTTP/1.1 103 Early Hints\r\nLink: </one.css>\r\n\r\nHTTP/1.1 100 Continue\r\n\r\n";
        const FINAL: &[u8] = b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok";
        for split in 0..=HINTS.len() {
            let mut early = Early { http: true, part: Part::EMPTY };
            let mut seen = Vec::new();
            let mut note = |head: &[u8]| seen.extend_from_slice(head);
            assert!(early.received(Part::fixed(&HINTS[..split]), &mut note).is_none());
            let rest = Text::from([&HINTS[split..], FINAL].concat());
            let final_answer = early.received(rest.into(), note).unwrap();
            assert_eq!(seen, HINTS);
            assert_eq!(&*final_answer, FINAL);
        }
    }
}
