//! Applications that speak HTTP/2 are asked like all others. Whoever has a request writes it with HTTP/1.1 into one end of a pair of
//! sockets. Here is the other end: each request becomes a call on a connection that many share, and its answer goes back the same way.
use super::{Connected, Contact, Member};
use crate::{
    buffers::Kind,
    grpc::{self, Call, End, Piece},
    http::{Chunks, write_field},
    part::Text,
    runtime::here,
    socket::{Either, Socket, first_of},
};
use std::{
    cell::{Cell, RefCell},
    future::{pending, poll_fn},
    io::{self, Write},
    mem,
    pin::pin,
    rc::{Rc, Weak},
    task::Poll,
    time::Duration,
};

/// So much of a body is kept in case the request has to be sent again.
const KEPT: usize = 64 << 10;
/// Pieces of an answer go on together until there is so much of them.
const SMALL: usize = 16 << 10;

/// A connection that takes requests with HTTP/1.1, once the application is there.
pub async fn connect(member: &Rc<Member>, time: Duration, contact: &Contact) -> io::Result<Box<Connected>> {
    here().limit(time);
    let contact = Rc::new(contact.clone());
    let revision = member.revision();
    grpc::reach(member, time, &contact).await?;
    let (socket, near) = Socket::pair()?;
    let (member, own) = (Rc::downgrade(member), contact.clone());
    here().spawn(async move {
        let mut came = Vec::new();
        while serve(&near, &mut came, &member, time, &own).await.is_some() {}
    });
    let is_for_one = Cell::new(contact.told.is_some());
    Ok(Box::new(Connected { socket, revision, from: contact.from, is_for_one, seat: RefCell::default(), translated: Some(contact) }))
}

/// What is still to come of the body of a request.
enum Rest {
    Left(u64),
    Chunks(Chunks),
}

impl Rest {
    fn of(head: &[u8]) -> Option<Self> {
        let mut rest = Self::Left(0);
        for line in head.split(|&c| c == b'\n') {
            let Some(at) = line.iter().position(|&c| c == b':') else { continue };
            let (name, value) = (&line[..at], line[at + 1..].trim_ascii());
            if name.eq_ignore_ascii_case(b"transfer-encoding") {
                return Some(Self::Chunks(Chunks::default()));
            }
            if name.eq_ignore_ascii_case(b"content-length") {
                rest = Self::Left(number(value)?);
            }
        }
        Some(rest)
    }

    fn is_over(&self) -> bool {
        match self {
            Self::Left(left) => *left == 0,
            Self::Chunks(chunks) => chunks.is_done(),
        }
    }

    /// Takes what belongs to the body out of what has come. Nothing if that cannot be read.
    fn take(&mut self, came: &mut Vec<u8>) -> Option<Vec<u8>> {
        let (content, used) = match self {
            Self::Left(left) => {
                let size = usize::try_from(*left).unwrap_or(usize::MAX).min(came.len());
                *left -= size as u64;
                (size, size)
            }
            Self::Chunks(chunks) => chunks.read(came)?,
        };
        let rest = came.split_off(used);
        let mut piece = mem::replace(came, rest);
        piece.truncate(content);
        Some(piece)
    }
}

fn number(value: &[u8]) -> Option<u64> {
    // A sign is no digit, but could be read.
    if value.iter().all(u8::is_ascii_digit) { std::str::from_utf8(value).ok()?.parse().ok() } else { None }
}

/// Waits for more of a request. Nothing if nobody asks any more.
async fn more(socket: &Socket, came: &mut Vec<u8>) -> Option<()> {
    let part = socket.receive().await.ok().filter(|part| !part.is_empty())?;
    came.extend_from_slice(&part);
    Some(())
}

/// Passes one request on and its answer back. Returns nothing when the connection is of no more use. Whoever asks sees that it ends, and
/// does what is done with every connection that breaks.
async fn serve(socket: &Socket, came: &mut Vec<u8>, member: &Weak<Member>, time: Duration, contact: &Rc<Contact>) -> Option<()> {
    let head = loop {
        if let Some(at) = came.windows(4).position(|four| four == b"\r\n\r\n") {
            let rest = came.split_off(at + 4);
            break mem::replace(came, rest);
        }
        more(socket, came).await?;
    };
    let member = member.upgrade()?;
    let fields = grpc::fields_of(&head, contact.secured.is_some(), false);
    let mut rest = Rest::of(&head)?;
    let (is_whole, is_head) = (rest.is_over(), head.starts_with(b"HEAD "));
    let is_safe = is_whole && (is_head || head.starts_with(b"GET ") || head.starts_with(b"OPTIONS "));
    let (mut kept, mut is_second) = (Some(Vec::new()), false);
    socket.kind.set(if is_whole { Kind::Short } else { Kind::Long });
    loop {
        let call = start(&member, time, contact, &fields, is_whole).await?;
        let body = (!is_whole).then_some((&mut rest, &mut kept));
        let is_unseen = match talk(socket, came, body, &call, is_head).await? {
            Ended::Whole => break,
            Ended::Broken => return None,
            Ended::Unanswered(End::Refused | End::Away(_)) => true,
            // It may have closed the connection before the request was there.
            Ended::Unanswered(End::Lost(_)) => is_safe && !call.is_first(),
            Ended::Unanswered(_) => false,
        };
        if is_second || !is_unseen || kept.is_none() {
            return None;
        }
        is_second = true;
    }
    // An answer can be complete before the application has all of the request. The next request begins behind that.
    while !rest.is_over() {
        if came.is_empty() {
            more(socket, came).await?;
        }
        rest.take(came)?;
    }
    socket.kind.set(Kind::Short);
    Some(())
}

/// Starts a call as soon as a connection has room for it.
async fn start(member: &Rc<Member>, time: Duration, contact: &Rc<Contact>, fields: &[(&[u8], &[u8])], is_whole: bool) -> Option<Call> {
    here().limit(time);
    let call = loop {
        if grpc::has_room(member, contact) {
            break grpc::call(member, time, contact, fields, is_whole);
        }
        // Others may wait for the same connection and take all of its room.
        if grpc::reach(member, time, contact).await.is_err() {
            break None;
        }
    };
    here().unlimited();
    call
}

/// How a call ended.
enum Ended {
    Whole,
    /// Nothing of an answer went on.
    Unanswered(End),
    Broken,
}

/// Both directions at the same time, because an application may answer before it has all of the request. Returns nothing if nobody waits
/// for the answer any more.
async fn talk(
    socket: &Socket,
    came: &mut Vec<u8>,
    body: Option<(&mut Rest, &mut Option<Vec<u8>>)>,
    call: &Call,
    is_head: bool,
) -> Option<Ended> {
    let down = pin!(pass_answer(socket, call, is_head));
    let up = pin!(pass_request(socket, came, body, call));
    match first_of(down, up).await {
        Either::First(ended) => Some(ended),
        Either::Second(()) => None,
    }
}

/// Passes the body on. Ends only when nobody asks any more.
async fn pass_request(socket: &Socket, came: &mut Vec<u8>, body: Option<(&mut Rest, &mut Option<Vec<u8>>)>, call: &Call) {
    if let Some((rest, kept)) = body {
        // This is empty, unless another connection has not taken the request.
        let again = kept.clone().unwrap_or_default();
        send(call, &again).await;
        while !rest.is_over() {
            if came.is_empty() && more(socket, came).await.is_none() {
                return;
            }
            let Some(piece) = rest.take(came) else { return };
            match kept {
                Some(kept) if kept.len() + piece.len() <= KEPT => kept.extend_from_slice(&piece),
                _ => *kept = None,
            }
            send(call, &piece).await;
        }
        call.finish();
    }
    // What comes now belongs to the next request.
    if came.is_empty() && more(socket, came).await.is_none() {
        return;
    }
    pending().await
}

async fn send(call: &Call, mut bytes: &[u8]) {
    while !bytes.is_empty() {
        bytes = &bytes[call.send(bytes).await..];
    }
}

/// Passes the answer on. Its end is only told if it is complete.
async fn pass_answer(socket: &Socket, call: &Call, is_head: bool) -> Ended {
    while let Some(fields) = call.early().await {
        let mut text = Text::new();
        text.extend_from_slice(b"HTTP/1.1 103 \r\n");
        fields.iter().filter(|(name, _)| *name == b"link").for_each(|(name, value)| write_field(name, value, &mut text));
        text.extend_from_slice(b"\r\n");
        if socket.send(text.into(), false).await.is_err() {
            return Ended::Broken;
        }
    }
    let (status, fields, is_last) = match call.start().await {
        Ok(start) => start,
        Err(end) => return Ended::Unanswered(end),
    };
    let mut text = Text::new();
    let _ = write!(text, "HTTP/1.1 {status} \r\n");
    let mut length = None;
    for (name, value) in fields.iter().filter(|(name, _)| !grpc::OF_CONNECTION.contains(name)) {
        if name == b"content-length" {
            let Some(size) = number(value).filter(|&size| length.is_none_or(|length| length == size)) else { return Ended::Broken };
            if length.replace(size).is_some() {
                continue;
            }
        }
        write_field(name, value, &mut text);
    }
    let is_bare = is_head || matches!(status, 204 | 304);
    let is_chunked = !is_bare && !is_last && length.is_none();
    if is_chunked {
        text.extend_from_slice(b"transfer-encoding: chunked\r\n");
    } else if !is_bare && is_last && length.is_none() {
        text.extend_from_slice(b"content-length: 0\r\n");
    }
    text.extend_from_slice(b"\r\n");
    let (mut total, mut unread) = (0, 0);
    loop {
        let next = match if_ready(call.next()).await {
            Some(next) => next,
            None => {
                // Nothing more is here, so what waits goes on.
                if flush(socket, &mut text, call, &mut unread).await.is_err() {
                    return Ended::Broken;
                }
                call.next().await
            }
        };
        match next {
            Ok(Piece::Body(part)) => {
                total += part.len() as u64;
                unread += part.len();
                if is_bare {
                    continue;
                }
                // What is too much would be read as the next answer.
                if length.is_some_and(|length| total > length) {
                    return Ended::Broken;
                }
                if is_chunked {
                    let _ = write!(text, "{:x}\r\n", part.len());
                }
                if part.len() <= SMALL {
                    text.extend_from_slice(&part);
                } else {
                    if socket.send_both(mem::take(&mut text), part, false).await.is_err() {
                        return Ended::Broken;
                    }
                    call.consumed(mem::take(&mut unread));
                }
                if is_chunked {
                    text.extend_from_slice(b"\r\n");
                }
                if text.len() >= SMALL && flush(socket, &mut text, call, &mut unread).await.is_err() {
                    return Ended::Broken;
                }
            }
            Ok(end) => {
                if is_chunked {
                    text.extend_from_slice(b"0\r\n");
                    if let Piece::After(fields) = &end {
                        let is_meant = |name: &[u8]| !grpc::OF_CONNECTION.contains(&name) && name != b"content-length";
                        fields.iter().filter(|(name, _)| is_meant(name)).for_each(|(name, value)| write_field(name, value, &mut text));
                    }
                    text.extend_from_slice(b"\r\n");
                } else if !is_bare && length.is_some_and(|length| total != length) {
                    return Ended::Broken;
                }
                return if flush(socket, &mut text, call, &mut unread).await.is_ok() { Ended::Whole } else { Ended::Broken };
            }
            Err(_) => return Ended::Broken,
        }
    }
}

/// Sends what waits. Only then may more of the answer come, so nothing piles up for somebody who reads slowly.
async fn flush(socket: &Socket, text: &mut Text, call: &Call, unread: &mut usize) -> io::Result<()> {
    if !text.is_empty() {
        socket.send(mem::take(text).into(), false).await?;
    }
    if *unread > 0 {
        call.consumed(mem::take(unread));
    }
    Ok(())
}

async fn if_ready<T>(work: impl Future<Output = T>) -> Option<T> {
    let mut work = pin!(work);
    poll_fn(|context| match work.as_mut().poll(context) {
        Poll::Ready(done) => Poll::Ready(Some(done)),
        Poll::Pending => Poll::Ready(None),
    })
    .await
}
