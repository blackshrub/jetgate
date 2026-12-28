//! Calls with gRPC. Both directions go at once, and each piece goes on as soon as it is here: nothing is held, made smaller or stored.
use super::{
    App, Body, Client, Fault, Head, Hold, IN_MEMORY, Kept, Known, MOST_HELD, Next, Part, Plan, Refused, Reply, Reused, Shape, Text,
    add_lines, complete, fault, group_for, here, hold_body, http, say, write_field,
};
use crate::{
    application::Busy,
    grpc::{self, Call, End, Piece},
    runtime::sleep,
    socket::{Either, first_of},
    streams,
};
use grpcweb::Form;
use protocols::Fields;
use std::{
    cell::Cell,
    future::poll_fn,
    io::{self, ErrorKind, Write as _},
    mem,
    pin::pin,
    rc::Rc,
    task::Poll,
    time::{Duration, Instant},
};

/// A request that is not longer than this can go to another member until its answer begins.
const MOST_KEPT: usize = 64 << 10;

/// Whoever has closed its side of a connection gets what the application says within this time.
const LAST_WORDS: Duration = Duration::from_secs(1);

/// A browser cannot send a call as it is. It packs it into an ordinary request, and gets the answer in the same way: gRPC-Web.
struct Web {
    /// How the request comes, and how the answer goes back.
    form: Form,
    wanted: Form,
    /// The type of the messages for the application.
    kind: Vec<u8>,
}

impl Web {
    fn of(known: &Known) -> Option<Self> {
        let mut kinds = known.header(b"content-type");
        let (Some(kind), None, b"POST") = (kinds.next(), kinds.next(), known.method()) else { return None };
        let (form, kind) = grpcweb::form(kind)?;
        Some(Self { form, wanted: grpcweb::wanted(form, known.header(b"accept").next()), kind })
    }

    /// Whether this field of the request is about the way between the browser and here, which ends here.
    fn takes(name: &[u8]) -> bool {
        let ours =
            ["accept", "connection", "content-length", "content-type", "keep-alive", "proxy-connection", "transfer-encoding", "x-grpc-web"];
        ours.iter().any(|ours| name.eq_ignore_ascii_case(ours.as_bytes()))
    }
}

/// Where the body of a request comes from.
enum Source<'v> {
    Visitor(&'v streams::Client),
    /// All of it is here.
    Kept(Kept),
}

/// The body of the request.
struct Upload<'v> {
    source: Source<'v>,
    parts: Vec<Part>,
    /// The part that goes next, and how much of it has gone.
    next: (usize, usize),
    size: usize,
    /// The request has no body, which its first frame says.
    is_absent: bool,
    is_whole: bool,
    after: Option<Fields>,
    /// All that has come of it is still here.
    is_kept: bool,
    /// So long it may be. Zero: any size.
    most: u64,
}

impl Upload<'_> {
    /// Passes it on as it comes and as there is room. Returns whether that was all, or else it is too long.
    async fn pass(&mut self, call: &Call, is_answered: &Cell<bool>) -> io::Result<bool> {
        loop {
            while let Some(part) = self.parts.get(self.next.0) {
                self.next.1 += call.send(&part[self.next.1..]).await;
                if self.next.1 == part.len() {
                    self.next = (self.next.0 + 1, 0);
                }
            }
            if is_answered.get() || self.size > MOST_KEPT {
                self.parts.clear();
                (self.is_kept, self.next) = (false, (0, 0));
            }
            if self.is_whole {
                call.finish(self.after.as_ref());
                return Ok(true);
            }
            let part = match &mut self.source {
                Source::Visitor(visitor) => visitor.body().await?,
                Source::Kept(kept) => kept.next().await?,
            };
            if part.is_empty() {
                self.is_whole = true;
                self.after = if let Source::Visitor(visitor) = self.source { visitor.after_body() } else { None };
            } else {
                self.size += part.len();
                if self.most > 0 && self.size as u64 > self.most {
                    return Ok(false);
                }
                self.parts.push(part);
            }
        }
    }
}

/// What both directions of a call know of each other.
#[derive(Default)]
struct Marks {
    /// The start of the answer has gone to the visitor.
    is_answered: Cell<bool>,
    /// The visitor is taking a piece, and has only so much time for it.
    is_giving: Cell<bool>,
    /// When there was a connection.
    connected: Cell<Option<u64>>,
    /// How the answer is packed for a browser.
    packs: Cell<Option<Form>>,
}

impl Marks {
    async fn give(&self, taking: impl Future<Output = io::Result<()>>) -> io::Result<()> {
        self.is_giving.set(true);
        taking.await?;
        self.is_giving.set(false);
        Ok(())
    }
}

pub async fn forward<'s>(client: &mut Client<'_>, plan: &mut Plan<'s>, app: &'s App) -> io::Result<Option<Next<'s>>> {
    // What another application should have got is held as it came, and nobody has unpacked it.
    let web = Web::of(&plan.known).filter(|_| plan.has_come() == 0);
    let packs = web.as_ref().map(|web| web.wanted);
    let source = match (&web, &*client) {
        (Some(web), _) => {
            client.hold(false);
            plan.upgrade = None;
            // What cannot be unpacked never gets to an application, and neither does somebody who sends slowly.
            let packed = Some(grpcweb::Request::new(web.form));
            let hold = Hold { most: u64::MAX, memory: IN_MEMORY, otherwise: MOST_HELD, packed };
            match Reused::new(hold_body(client, plan, hold)).await? {
                Ok(true) => Source::Kept(Kept::of(plan)),
                Ok(false) | Err(413) => return refuse(client, plan, app, (Some(told(&End::TooLong)), packs), 413).await,
                Err(status) => return Ok(Some(Next::Refuse(status))),
            }
        }
        (None, Client::Many(visitor)) => Source::Visitor(visitor),
        _ => {
            let text = b"Calls with gRPC need HTTP/2 or HTTP/3.\n".to_vec();
            return say(client, &mut plan.known, 505, None, ("text/plain", text)).await.map(|()| None);
        }
    };
    let Some((group, contact)) = group_for(&plan.known, app) else { return Ok(Some(plan.failed(app, 502))) };
    let contact = Rc::new(contact);
    let settings = plan.settings();
    let (retry, times) = (&settings.retry, &settings.times);
    let text = complete(plan, app, false);
    let mut fields = fields_of(&text, contact.secured.is_some());
    if let Some(web) = &web {
        fields.retain(|(name, _)| !Web::takes(name));
        fields.push((b"content-type", &web.kind));
    }
    let given = |name: &[u8]| fields.iter().find(|field| field.0.eq_ignore_ascii_case(name)).map(|field| field.1);
    let is_call = given(b"content-type").is_some_and(|kind| kind.starts_with(b"application/grpc"));
    let started = here().now();
    let due = given(b"grpc-timeout").and_then(time_of).map(|time| started + time.as_millis() as u64);
    let held = mem::replace(&mut plan.held, Part::EMPTY);
    let is_whole = plan.known.gets || plan.body == Body::NONE;
    let most = if settings.is_upload_chosen && web.is_none() { settings.upload } else { 0 };
    let size = held.len();
    let mut upload = Upload { source, parts: vec![], next: (0, 0), size, is_absent: is_whole, is_whole, after: None, is_kept: true, most };
    if !held.is_empty() {
        upload.parts.push(held);
    }
    plan.is_spent = true;
    let key = group.key().map_or(Vec::new(), |text| plan.known.filled(text));
    let most = if retry.tries == 0 { group.members().len() } else { retry.tries as usize };
    let own = group.own(&plan.known);
    let (mut tried, mut tries, mut status) = (0, 0, 502);
    let mut again = None;
    loop {
        let is_again = again.is_some();
        let mut chosen = again.take().map_or_else(|| group.choose(&key, tried, own), Ok);
        if matches!(chosen, Err(Refused::Full)) && group.has_queue() {
            chosen = Reused::new(group.wait(&key, tried, own)).await;
        }
        let (number, busy) = match chosen {
            Ok(chosen) => chosen,
            Err(why) => {
                if tries == 0 && why == Refused::Full {
                    fault::full(&group, &plan.known);
                    status = 503;
                } else if tries == 0 && group.is_paused() {
                    fault::paused(&group, &plan.known);
                    status = 503;
                }
                let told = is_call.then_some((14, "The application is not available."));
                return refuse(client, plan, app, (told, packs), status).await;
            }
        };
        let member = busy.0.clone();
        plan.known.place = group.cookie(&plan.known, own, number, tried);
        let since = plan.known.setup.counts().then(Instant::now);
        plan.known.reply = Reply { member: Some(member.clone()), since, ..Reply::default() };
        let marks = Marks { packs: Cell::new(packs), ..Marks::default() };
        let end = match grpc::call(&member, times.connect, &contact, &fields, upload.is_absent) {
            Some(call) => {
                let talk = talk(client, plan, app, (&busy, &call), &mut upload, &marks, (started, due));
                Reused::new(talk).await?
            }
            None => Some(End::Refused),
        };
        plan.known.reply.whole = here().now() - started;
        if web.is_none() {
            plan.known.body = upload.size as u64;
        }
        let Some(end) = end else { return Ok(None) };
        let (code, sentence) = told(&end);
        if marks.is_answered.get() {
            fault::cut(&plan.known, &end.why());
            let packs = marks.packs.get();
            if matches!(client, Client::One(_)) && (packs.is_none() || marks.is_giving.get()) {
                // Nothing can say here how it went, so the answer must not look complete.
                return Err(ErrorKind::ConnectionAborted.into());
            }
            return say_end(client, packs, (code, sentence)).await.map(|()| None);
        }
        // An application that is about to leave refuses what comes too late for it. A new connection leads to the one after it.
        let is_untouched = matches!(end, End::Away(_) | End::Refused) && upload.is_kept;
        upload.next = (0, 0);
        // The limit of the visitor says nothing about the application.
        let is_past = due.is_some_and(|due| here().now() >= due);
        if matches!(end, End::Refused) && is_untouched && !is_again && !busy.is_over() {
            again = Some((number, busy));
            continue;
        }
        let fault = match &end {
            _ if busy.is_over() => Fault::ended(),
            End::Away(e) => Fault::away(e, times.connect),
            End::TooLong => Fault::of_client(413),
            End::Late if is_past => Fault::of_client(504),
            end => Fault::silent(&end.why(), times.answer),
        };
        status = fault.status;
        fault.log(&plan.known);
        if !busy.is_over() && !is_past && !matches!(end, End::TooLong) {
            member.has_failed(|| if fault.why().is_empty() { format!("it answered with {status}") } else { fault.why().to_owned() });
        }
        (tried, tries) = (tried | 1u64.checked_shl(number as u32).unwrap_or(0), tries + 1);
        let is_wanted = retry.on_failure || retry.statuses.contains(&status);
        let has_time = retry.time.is_zero() || here().now() - started < retry.time.as_millis() as u64;
        if !is_untouched || !is_wanted || !has_time || tries >= most {
            return refuse(client, plan, app, (is_call.then_some((code, sentence)), packs), status).await;
        }
    }
}

/// Whether what this request brings is of the kind that calls have: `application/grpc`, or `application/grpc+` and the form of its messages.
/// Browsers write `-web` or `-web-text` before the plus.
pub fn is_call(r: &http::Request) -> bool {
    fn behind<'a>(text: &'a [u8], start: &[u8]) -> Option<&'a [u8]> {
        text.split_at_checked(start.len()).filter(|(text, _)| text.eq_ignore_ascii_case(start)).map(|(_, rest)| rest)
    }
    let mut kinds = r.headers.iter().filter(|(name, _)| name.eq_ignore_ascii_case(b"content-type"));
    let (Some((_, kind)), None) = (kinds.next(), kinds.next()) else { return false };
    let Some(rest) = behind(kind, b"application/grpc") else { return false };
    let rest = behind(rest, b"-web-text").or_else(|| behind(rest, b"-web")).unwrap_or(rest);
    let is_form = |form: &[u8]| (1..=32).contains(&form.len()) && form.iter().all(|c| c.is_ascii_alphanumeric() || b"-._".contains(c));
    rest.is_empty() || rest.strip_prefix(b"+").is_some_and(is_form)
}

/// The fields of a request with HTTP/2, out of its text.
fn fields_of(text: &[u8], is_secure: bool) -> Vec<(&[u8], &[u8])> {
    let mut lines = text.split(|&c| c == b'\n').map(<[u8]>::trim_ascii_end).filter(|line| !line.is_empty());
    let mut start = lines.next().unwrap_or_default().splitn(3, |&c| c == b' ');
    let mut next = || start.next().unwrap_or_default();
    let scheme: &[u8] = if is_secure { b"https" } else { b"http" };
    let mut fields = vec![(&b":method"[..], next()), (b":scheme", scheme), (b":authority", b""), (b":path", next())];
    for line in lines {
        let Some(at) = line.iter().position(|&c| c == b':') else { continue };
        let (name, value) = (&line[..at], line[at + 1..].trim_ascii());
        if name.eq_ignore_ascii_case(b"host") {
            fields[2].1 = value;
        } else if !name.eq_ignore_ascii_case(b"te") {
            fields.push((name, value));
        }
    }
    fields.push((b"te", b"trailers"));
    fields
}

/// Reads `grpc-timeout`: up to eight digits and a unit.
fn time_of(value: &[u8]) -> Option<Duration> {
    let (unit, digits) = value.split_last()?;
    if digits.is_empty() || digits.len() > 8 || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let number = digits.iter().fold(0, |number, digit| number * 10 + u64::from(digit - b'0'));
    Some(match unit {
        b'H' => Duration::from_secs(number * 3600),
        b'M' => Duration::from_secs(number * 60),
        b'S' => Duration::from_secs(number),
        b'm' => Duration::from_millis(number),
        b'u' => Duration::from_micros(number),
        b'n' => Duration::from_nanos(number),
        _ => return None,
    })
}

const UNFINISHED: (u8, &str) = (13, "The application did not complete its answer.");

/// The status that gRPC has for this end, and a sentence about it.
fn told(end: &End) -> (u8, &'static str) {
    match end {
        End::Late => (4, "The application did not answer in time."),
        End::TooLong => (8, "The request is longer than this server allows."),
        End::Reset(_) => UNFINISHED,
        End::Lost(e) if e.kind() == ErrorKind::InvalidData => (13, "The answer of the application is not valid."),
        _ => (14, "The application is not available."),
    }
}

/// Says that there is no answer. Visitors with gRPC do not understand a status such as 502, so they get one of their own.
async fn refuse<'s>(
    client: &mut Client<'_>,
    plan: &mut Plan<'s>,
    app: &'s App,
    (told, packs): (Option<(u8, &str)>, Option<Form>),
    status: u16,
) -> io::Result<Option<Next<'s>>> {
    let has_page = plan.settings().errors.iter().any(|page| page.statuses.contains(&status));
    let Some((code, sentence)) = told.filter(|_| !has_page) else { return Ok(Some(plan.failed(app, status))) };
    let mut head = Text::new();
    let _ = write!(head, "HTTP/1.1 200 OK\r\ngrpc-status: {code}\r\ngrpc-message: {sentence}\r\n");
    let packed = packs.and_then(|form| grpcweb::answer_type(form, b"application/grpc"));
    write_field(b"content-type", packed.as_deref().unwrap_or(b"application/grpc"), &mut head);
    add_lines(&mut plan.known, 200, true, &mut head);
    // The log and the numbers tell what really happened.
    plan.known.status = status;
    client.answer(head, Body::Chunked, Part::EMPTY, true).await.map(|()| None)
}

/// Ends an answer that has begun with the status of the call.
async fn say_end(client: &mut Client<'_>, packs: Option<Form>, (code, sentence): (u8, &str)) -> io::Result<()> {
    let code = code.to_string();
    let fields = [(&b"grpc-status"[..], code.as_bytes()), (b"grpc-message", sentence.as_bytes())];
    end_with(client, packs, fields.into_iter()).await
}

/// Ends an answer with these fields. A browser cannot see any that come after the body, so for it they are the last piece of the body.
async fn end_with<'f>(client: &mut Client<'_>, packs: Option<Form>, fields: impl Iterator<Item = (&'f [u8], &'f [u8])>) -> io::Result<()> {
    let mut out = Text::new();
    if let Some(form) = packs {
        grpcweb::Answer::new(form).end(fields, &mut out);
        return client.send(out.into(), true).await;
    }
    fields.for_each(|(name, value)| write_field(name, value, &mut out));
    if let Client::Many(visitor) = client { visitor.trailers(&out) } else { client.send(Part::EMPTY, true).await }
}

/// Waits for the application as long as somebody waits for its answer.
async fn unless_gone<T>(client: &mut Client<'_>, is_answered: bool, coming: impl Future<Output = T>) -> io::Result<T> {
    let mut coming = pin!(coming);
    let came = poll_fn(|context| match coming.as_mut().poll(context) {
        Poll::Pending if client.is_silent() => Poll::Ready(None),
        came => came.map(Some),
    });
    if let Some(came) = came.await {
        return Ok(came);
    }
    let left = async {
        match client {
            Client::One(client) if !is_answered => client.has_left().await,
            // Within an answer there is no way to ask. Hardly anybody who closes one side goes on reading.
            _ => sleep(LAST_WORDS).await,
        }
    };
    match first_of(coming, pin!(left)).await {
        Either::First(came) => Ok(came),
        Either::Second(()) => Err(ErrorKind::ConnectionAborted.into()),
    }
}

/// Passes both directions on until the application has ended. Returns how the call ended if its answer is not complete.
async fn talk(
    client: &mut Client<'_>,
    plan: &mut Plan<'_>,
    app: &App,
    (busy, call): (&Busy, &Call),
    upload: &mut Upload<'_>,
    marks: &Marks,
    (started, due): (u64, Option<u64>),
) -> io::Result<Option<End>> {
    // Without a limit that somebody has chosen, an application may take its time: it may have nothing to say for hours. Whether it is still
    // there shows by other means.
    let visitor = if let Client::Many(visitor) = client { Some(*visitor) } else { None };
    let (stream, times) = (visitor.map(streams::Client::stream), &plan.settings().times);
    let patience = times.is_answer_chosen.then_some(times.answer.as_millis() as u64);
    let in_a_while = |time: Duration| here().now() + time.as_millis() as u64;
    let mut sign_due = visitor.and_then(streams::Client::may_be_silent).map(in_a_while);
    let mut is_sent = upload.is_absent;
    let mut answer_due = None;
    let mut up = pin!(upload.pass(call, &marks.is_answered));
    let mut down = pin!(pass_answer(client, plan, app, call, marks, started));
    poll_fn(|context| {
        let now = here().now();
        if stream.as_ref().is_some_and(|stream| stream.is_over()) {
            return Poll::Ready(Err(ErrorKind::ConnectionAborted.into()));
        }
        if busy.is_over() {
            return Poll::Ready(Ok(Some(End::Lost(Rc::new(ErrorKind::ConnectionAborted.into())))));
        }
        let limit = |answer_due: Option<u64>| due.into_iter().chain(answer_due.filter(|_| !marks.is_answered.get())).min();
        if limit(answer_due).is_some_and(|limit| now >= limit) {
            return Poll::Ready(Ok(Some(End::Late)));
        }
        // Only a visitor that takes a piece has a limit of its own. It must not end the other direction.
        if !marks.is_giving.get() {
            let _ = here().is_late();
        }
        if sign_due.is_some_and(|due| now >= due) {
            sign_due = visitor.and_then(streams::Client::may_be_silent).map(in_a_while);
        }
        if call.is_up() && marks.connected.get().is_none() {
            marks.connected.set(Some(now - started));
        }
        if let Poll::Ready(done) = down.as_mut().poll(context) {
            return Poll::Ready(done);
        }
        let _ = here().is_late();
        if !is_sent && let Poll::Ready(is_whole) = up.as_mut().poll(context)? {
            if !is_whole {
                return Poll::Ready(Ok(Some(End::TooLong)));
            }
            is_sent = true;
        }
        if is_sent && call.is_up() && answer_due.is_none() {
            answer_due = patience.map(|patience| now + patience);
        }
        if let Some(next) = limit(answer_due).into_iter().chain(sign_due).min() {
            here().remind(Duration::from_millis(next.saturating_sub(now)));
        }
        Poll::Pending
    })
    .await
}

async fn pass_answer(
    client: &mut Client<'_>,
    plan: &mut Plan<'_>,
    app: &App,
    call: &Call,
    marks: &Marks,
    started: u64,
) -> io::Result<Option<End>> {
    let (status, fields, mut is_last) = match unless_gone(client, false, call.start()).await? {
        Ok(start) => start,
        Err(end) => return Ok(Some(end)),
    };
    let (is_copy, reply) = (plan.known.is_copy, &mut plan.known.reply);
    (reply.status, reply.head) = (status, here().now() - started);
    reply.connected = marks.connected.get().unwrap_or_default();
    reply.count(is_copy);
    reply.member.iter().for_each(|member| member.health.has_answered());
    let mut text = Text::new();
    let _ = write!(text, "HTTP/1.1 {status} {}\r\n", http::reason(status));
    let is_web = marks.packs.get().is_some();
    let kind = marks.packs.get().and_then(|form| grpcweb::answer_type(form, fields.get(b"content-type")?));
    if kind.is_none() {
        // A page for an error, for example, is none of our packing.
        marks.packs.set(None);
    }
    // For a browser the body gets another length, and nothing comes after it.
    let is_other = |name: &[u8]| is_web && (name == b"content-length" || name == b"trailer" || kind.is_some() && name == b"content-type");
    fields.iter().filter(|(name, _)| !is_other(name)).for_each(|(name, value)| write_field(name, value, &mut text));
    kind.iter().for_each(|kind| write_field(b"content-type", kind, &mut text));
    text.extend_from_slice(b"\r\n");
    let mut read = http::Fields::new();
    let shape = Shape { is_page: false, is_kept: false, age: None };
    let head = match http::response(&text, plan.known.is_head(), &mut read) {
        Head::Ok(r) => shape.apply(&mut plan.known, app, &r).ok().and_then(|sender| Some((sender.head?, sender.body))),
        _ => None,
    };
    let Some((head, body)) = head else {
        return Ok(Some(End::Lost(Rc::new(io::Error::new(ErrorKind::InvalidData, "its answer is not valid")))));
    };
    // Without its length in the head, only an answer that can have no body has none.
    let has_body = !is_web || body != Body::NONE;
    is_last |= !has_body;
    marks.is_answered.set(true);
    marks.give(client.answer(head, if has_body { Body::Chunked } else { Body::NONE }, Part::EMPTY, is_last)).await?;
    let packs = marks.packs.get();
    while !is_last {
        match unless_gone(client, true, call.next()).await? {
            Ok(Piece::Body(mut part)) => {
                let size = part.len();
                if let Some(form @ Form::Text) = packs {
                    let mut text = Text::new();
                    grpcweb::Answer::new(form).write(&part, &mut text);
                    part = text.into();
                }
                marks.give(client.send(part, false)).await?;
                call.consumed(size);
                continue;
            }
            Ok(Piece::After(fields)) => marks.give(end_with(client, packs, fields.iter())).await?,
            // Only the status at the end tells a browser that this was all.
            Ok(Piece::End) if packs.is_some() => marks.give(say_end(client, packs, UNFINISHED)).await?,
            Ok(Piece::End) => marks.give(client.send(Part::EMPTY, true)).await?,
            Err(end) => return Ok(Some(end)),
        }
        is_last = true;
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_read() {
        assert_eq!(time_of(b"300m"), Some(Duration::from_millis(300)));
        assert_eq!(time_of(b"2H"), Some(Duration::from_secs(7200)));
        for wrong in [&b""[..], b"m", b"3", b"+3S", b"123456789S", b"3x"] {
            assert_eq!(time_of(wrong), None);
        }
    }
}
