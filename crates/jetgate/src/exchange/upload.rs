//! Takes in the body of a request, and brings it to an application.
use super::{Client, Plan, fault, fault::Fault, fault_of_client, first_words, script};
use crate::{
    http::Body,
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
    Records,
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
            Self::Records => script::write_body(&part, &mut text),
        }
        text.into()
    }

    /// What follows the last piece.
    fn end(self) -> Part {
        match self {
            Self::Plain => Part::EMPTY,
            Self::Chunks => Part::fixed(b"0\r\n\r\n"),
            Self::Records => Part::fixed(&fastcgi::BODY_END),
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

    /// Keeps a part of the body in memory, behind what is here already.
    fn keep(&mut self, part: Part, length: Option<u64>) {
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
}

/// Takes in a body before it goes anywhere. Returns whether all of it is here, or the status if it does not come as it should. What is
/// missing still comes from the visitor.
pub async fn hold_body(client: &mut Client<'_>, plan: &mut Plan<'_>, mut hold: Hold) -> io::Result<Result<bool, u16>> {
    let settings = plan.settings();
    let length = if let Body::Length(length) = plan.body { Some(length) } else { None };
    let mut size = plan.has_come();
    let mut is_whole = length == Some(size);
    while !is_whole && size <= hold.most {
        here().limit(settings.times.body);
        let part = match client.body().await {
            Ok(part) => part,
            Err(e) => return fault_of_client(e).map(Err),
        };
        size += part.len() as u64;
        plan.known.body = size;
        if settings.upload > 0 && size > settings.upload {
            return Ok(Err(413));
        }
        is_whole = part.is_empty() || length == Some(size);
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
        plan.body = Body::Length(size);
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

/// What has become of the part of a body that is here.
enum Held {
    Sent,
    /// The answer came before that.
    Answered(io::Result<Part>),
    /// The application has closed the connection, and may have said why.
    Refused,
}

async fn send_held(plan: &mut Plan<'_>, link: &Socket, framing: Framing) -> io::Result<Held> {
    let time = plan.settings().times.app_send;
    let mut held = mem::replace(&mut plan.held, Part::EMPTY);
    let (mut more, mut filed, mut at) = (mem::take(&mut plan.more), plan.filed.take(), 0);
    let _weight = mem::take(&mut plan.weight);
    loop {
        if !held.is_empty() {
            here().limit(time);
            if link.send(framing.frame(held), false).await.is_err() {
                return Ok(Held::Refused);
            }
        }
        // The next piece is read while the last one leaves.
        held = if let Some(next) = more.next() {
            next
        } else if let Some(filed) = &mut filed
            && at < filed.size
        {
            let part = filed.spool.read(at..filed.size).await?;
            at += part.len() as u64;
            part
        } else if let Some(next) = filed.as_mut().and_then(|filed| filed.after.next()) {
            next
        } else {
            return Ok(Held::Sent);
        };
        if let Either::First(answer) = first_of(pin!(link.receive()), pin!(ready(()))).await {
            return Ok(Held::Answered(answer));
        }
    }
}

/// Passes on a body while it comes in. Returns the start of the answer, which may come before the body has ended, or what has gone wrong.
pub async fn send_body(client: &mut Client<'_>, plan: &mut Plan<'_>, link: &Socket, framing: Framing) -> io::Result<Result<Part, Fault>> {
    let settings = plan.settings();
    let times = &settings.times;
    plan.is_spent = true;
    match send_held(plan, link, framing).await? {
        Held::Sent => {}
        Held::Answered(answer) => return Ok(answer.map_err(|e| Fault::silent(&e, times.answer))),
        Held::Refused => return first_words(client, link, times.answer).await,
    }
    loop {
        here().limit(times.body);
        let part = match first_of(pin!(link.receive()), pin!(client.body())).await {
            // Nobody waits for the application as long as the body is not here.
            Either::First(Err(e)) if e.kind() == ErrorKind::TimedOut => return Ok(Err(Fault::of_client(408))),
            Either::First(answer) => return Ok(answer.map_err(|e| Fault::silent(&e, times.answer))),
            Either::Second(Ok(part)) => part,
            Either::Second(Err(e)) => return Ok(Err(Fault::of_client(fault_of_client(e)?))),
        };
        plan.known.body += part.len() as u64;
        // A slow visitor says nothing about how fast the application is.
        plan.known.reply.restart();
        if settings.upload > 0 && plan.known.body > settings.upload {
            return Ok(Err(Fault::of_client(413)));
        }
        let is_over = part.is_empty();
        let part = if is_over { framing.end() } else { framing.frame(part) };
        here().limit(times.app_send);
        // An application that has closed the connection may have said why.
        let has_left = is_over && part.is_empty() || link.send(part, false).await.is_ok();
        plan.is_sent = has_left && is_over;
        if !has_left || is_over {
            return first_words(client, link, times.answer).await;
        }
    }
}
