//! Requests of the server's own that go out beside that of a visitor: the question whether it may pass, and copies of it.
use super::{Client, Hold, MOST_HELD, Plan, answer, fault, hold_body, without};
use crate::{
    http::{self, Body, write_field},
    known::{CONDITIONS, Carried, Known, Visitor, clean, encode},
    part::{Part, Text},
    reuse::Reused,
    route::{self, Next},
    runtime::here,
    setup::{OF_PROXIES, Setup},
    why,
};
use config::{
    model::{Answer, App, Area, Ask, Beside, CopyTo, To},
    pattern,
    value::Value,
};
use std::{
    cell::Cell,
    io::{self, ErrorKind, Write},
    mem,
    pin::pin,
    ptr,
    rc::Rc,
    sync::Arc,
};

/// So much of an answer waits until it is clear who gets it.
const MOST_ASIDE: usize = 1 << 20;
/// So many copies may be on their way in each worker, with so many bytes. A second application that is slow must not take up the memory.
const MOST_COPIES: usize = 1000;
const MOST_BYTES: usize = MOST_HELD as usize;
/// The places of the lines in a head are only counted so far.
const LONGEST_HEAD: usize = 64_000;

/// What is said about a body.
const ABOUT_BODIES: [&str; 3] = ["content-length", "transfer-encoding", "expect"];
/// In these, somebody who is asked learns what the visitor wants. Nobody else may say so.
const ABOUT_REQUESTS: [&str; 4] = ["x-forwarded-method", "x-forwarded-uri", "x-original-method", "x-original-url"];

fn has(names: &[&str], name: &[u8]) -> bool {
    names.iter().any(|one| one.as_bytes().eq_ignore_ascii_case(name))
}

/// A request like that of the visitor, up to the empty line, without some of its headers.
fn like(known: &Known, method: &[u8], is_left_out: impl Fn(&[u8]) -> bool) -> Text {
    let mut head = Text::new();
    [method, b" ", known.target(), b" ", known.protocol(), b"\r\n"].iter().for_each(|part| head.extend_from_slice(part));
    http::lines(known.lines()).filter(|(name, _)| !is_left_out(name)).for_each(|(name, value)| write_field(name, value, &mut head));
    head
}

/// The head of a request for a part of the page that the visitor gets.
pub fn for_part(known: &Known) -> Text {
    let other = ["accept-encoding", "range", "connection", "upgrade"];
    let mut head = like(known, b"GET", |name| has(&ABOUT_BODIES, name) || has(&CONDITIONS, name) || has(&other, name));
    head.extend_from_slice(b"\r\n");
    head
}

/// The application of a block that was made for it.
fn application<'s>(known: &mut Known<'s>, area: &'s Area) -> Next<'s> {
    known.area = area;
    if let Answer::App(app) = &area.answer { Next::Forward(app) } else { Next::Refuse(404) }
}

/// An answer that waits until it is clear who gets it.
#[derive(Default)]
pub struct Aside {
    head: Text,
    body: Vec<u8>,
    /// It is a part of a page and has so many bytes at most. Otherwise only what follows a no is read.
    most: Option<usize>,
}

impl Aside {
    pub fn for_page(most: usize) -> Self {
        Self { most: Some(most), ..Self::default() }
    }

    pub fn into_parts(self) -> (Text, Vec<u8>) {
        (self.head, self.body)
    }

    pub fn answer(&mut self, head: Text, first: &[u8]) -> io::Result<()> {
        self.head = head;
        self.send(first)
    }

    pub fn send(&mut self, part: &[u8]) -> io::Result<()> {
        // With a yes, nobody reads what else was said. A page shows nothing else.
        if (self.head.get(9) == Some(&b'2')) != self.most.is_some() {
            return Ok(());
        }
        if self.body.len() + part.len() > self.most.unwrap_or(MOST_ASIDE) {
            return Err(ErrorKind::OutOfMemory.into());
        }
        self.body.extend_from_slice(part);
        Ok(())
    }
}

/// Asks whether a request may pass. Returns what is done then, or nothing if the visitor has the answer of the one who was asked.
pub async fn ask<'s>(client: &mut Client<'_>, plan: &mut Plan<'s>, question: &'s Ask) -> io::Result<Option<Next<'s>>> {
    let known = &plan.known;
    let own_state = known.as_asked();
    super::tell_about_front(known);
    let own = if question.is_short { &[][..] } else { &ABOUT_REQUESTS };
    // What the application does not believe from a visitor is not to be believed here either.
    let of_proxies = if known.area.settings.like_nginx || known.is_from_front() { &[][..] } else { &OF_PROXIES };
    let is_told = |name: &[u8]| known.site.told.iter().any(|told| told.as_bytes().eq_ignore_ascii_case(name));
    let is_believed = |name: &[u8]| has(of_proxies, name) || is_told(name);
    let mut head = like(known, b"GET", |name| has(&ABOUT_BODIES, name) || has(&CONDITIONS, name) || has(own, name) || is_believed(name));
    if !question.is_short {
        // It judges the path that the block and the file are found by, and not another way to write it.
        let (asked, mut uri) = (known.asked_path(), Vec::new());
        encode(clean(asked).flatten().as_deref().unwrap_or(asked), &mut uri);
        uri.extend_from_slice(&known.target()[asked.len()..]);
        let mut url = Vec::new();
        known.value(&Value::Scheme, &mut url);
        url.extend_from_slice(b"://");
        url.extend_from_slice(known.header(b"host").next().unwrap_or_default());
        url.extend_from_slice(&uri);
        for (name, value) in ABOUT_REQUESTS.iter().zip([known.method(), &uri, known.method(), &url]) {
            write_field(name.as_bytes(), value, &mut head);
        }
    }
    head.extend_from_slice(b"\r\n");
    let mut asked = Plan::new(known.setup, known.visitor, known.site, Next::Drop);
    let mut fields = http::Fields::new();
    match http::request_again(&head, &mut fields).filter(|_| head.len() < LONGEST_HEAD) {
        Some(r) => asked.known.read(&r),
        None => return Ok(Some(Next::Refuse(431))),
    };
    asked.known.carry_on(known.carried());
    asked.known.is_own = true;
    asked.next = match &question.who {
        Beside::Path(path) => {
            // What the visitor has asked for stands elsewhere, so the old query is of no use here.
            let (path, query) = known.way(path, None, false);
            asked.known.go_to(path, Some(query.unwrap_or_default()));
            route::set_out(&mut asked.known)
        }
        Beside::App(area) => application(&mut asked.known, area),
    };
    let mut aside = Aside::default();
    let mut listener = if question.is_short { Client::Nobody } else { Client::Aside(&mut aside) };
    let result = answer(&mut listener, &mut asked).await;
    asked.conclude().await;
    let (known, asked) = (&mut plan.known, &mut asked.known);
    known.learn(asked);
    for (slot, text) in &question.sets {
        known.set(*slot, asked.filled(text));
    }
    let status = if result.is_ok() { asked.status } else { 502 };
    let is_yes = matches!(status, 200..=299);
    // If the site has a page of its own for this, as a login has, the visitor gets that one.
    let has_page = known.area.settings.errors.iter().any(|page| page.statuses.contains(&status));
    let is_said = result.is_ok() && !question.is_short && !is_yes && !has_page && (status < 400 || !aside.body.is_empty());
    let keep = |names: &[&str], lines: &mut Vec<u8>| {
        let wanted = http::lines(&asked.answer_lines).filter(|(name, _)| has(names, name));
        wanted.for_each(|(name, value)| write_field(name, value, lines));
    };
    if !question.is_short && !is_said {
        // It may want to know the visitor again, or for longer.
        keep(&["set-cookie"], &mut known.cookies);
    }
    if is_yes {
        known.agree(question, own_state);
        return Ok(Some(route::answer(known)));
    }
    let is_no = matches!(status, 401 | 403);
    // Whoever has sent nothing yet is not refused, only asked who they are.
    if status == 403 || status == 401 && [&b"authorization"[..], b"cookie"].iter().any(|field| known.header(field).next().is_some()) {
        let asked = name(known, &question.who);
        // The query may hold secrets.
        let detail =
            format!("{} was asked whether the request may pass, and said no with {status}.", asked.split('?').next().unwrap_or_default());
        let at = known.area.settings.lines.ask;
        why::because(known, why::Kind::Ask, at, detail);
        if is_said {
            // The visitor reads the words of the one that was asked, so there is no place for the number.
            why::note(known, status);
        }
    }
    // If nobody has answered, the log says why already.
    let is_answer = asked.reply.status != 0 || asked.reply.member.is_none();
    if !is_no && (question.is_short || status >= 400) && is_answer {
        let why = match &result {
            Ok(()) => format!("it answered with {status}. A yes is 200 to 299, and a no is 401 or 403"),
            Err(e) if e.kind() == ErrorKind::OutOfMemory => "its answer is larger than 1 MB".to_owned(),
            Err(e) => format!("its answer has ended too early: {e}"),
        };
        fault::say(format!("{}: asked whether a request may pass, {why}", name(known, &question.who)), known);
    }
    if route::asks_the_same(known) {
        // It is the page for an error that came before anybody was asked, and that error stays.
        return Ok(Some(Next::Refuse(status)));
    }
    if !is_said {
        // The visitor learns how to show who it is.
        keep(&["www-authenticate"], &mut known.extra);
        if known.is_page && is_no {
            known.status = status;
        }
        return Ok(Some(Next::Refuse(if question.is_short && !is_no { 500 } else { status })));
    }
    let (mut head, body) = aside.into_parts();
    known.status = status;
    without(&mut head, b"content-length");
    let _ = write!(head, "content-length: {}\r\n", body.len());
    let length = Body::Length(body.len() as u64);
    let part = if known.is_head() { Part::EMPTY } else { Text::from(body).into() };
    client.answer(head, length, part, true).await?;
    Ok(None)
}

/// Counts a copy that is on its way, with the bytes of its body.
struct Room(usize);

thread_local!(static TAKEN: Cell<(usize, usize)> = const { Cell::new((0, 0)) });

impl Room {
    fn take(bytes: usize) -> Option<Self> {
        let (copies, all) = TAKEN.get();
        (copies < MOST_COPIES && all + bytes <= MOST_BYTES).then(|| {
            TAKEN.set((copies + 1, all + bytes));
            Self(bytes)
        })
    }
}

impl Drop for Room {
    fn drop(&mut self) {
        let (copies, all) = TAKEN.get();
        TAKEN.set((copies - 1, all - self.0));
    }
}

const FULL: &str = "its body is larger than 64 MB. To send copies without bodies, write: without body";
const BUSY: &str = "too many others are still on their way, so the second application does not keep up";

/// One body shared by all copies of a streamed upload. Its reservation ends with the request even if the upload stops early.
pub struct Pending<'s> {
    copies: &'s [CopyTo],
    body: Vec<u8>,
    room: Room,
}

/// Keeps the bytes before the framing for the first application is added.
pub fn collect(plan: &mut Plan<'_>, part: &[u8]) {
    let Some(pending) = &mut plan.copying else { return };
    if part.is_empty() && matches!(plan.body, Body::Length(_)) {
        // A body of known length would have been sent on its last byte.
        plan.copying = None;
        return;
    }
    let (copies, all) = TAKEN.get();
    let result = if pending.body.len() + part.len() > MOST_BYTES {
        Err(FULL)
    } else if all + part.len() > MOST_BYTES {
        Err(BUSY)
    } else {
        TAKEN.set((copies, all + part.len()));
        pending.room.0 += part.len();
        pending.body.extend_from_slice(part);
        if !part.is_empty() && plan.body != Body::Length(pending.body.len() as u64) {
            return;
        }
        Ok(Some(Rc::new(mem::take(&mut pending.body))))
    };
    let to = pending.copies;
    // Give back the reservation before counting each outgoing copy.
    plan.copying = None;
    dispatch(&plan.known, to.iter().filter(|copy| copy.with_body), result);
}

/// Where a copy goes.
enum Whom {
    Path(Vec<u8>, Option<Vec<u8>>),
    App(Arc<Area>),
}

/// Sends copies of a request to all who want one. Nobody waits for them. Returns what is to be done instead if the request is not as it
/// should be.
pub async fn copy<'s>(client: &mut Client<'_>, plan: &mut Plan<'s>, copies: &'s [CopyTo], most: u64) -> io::Result<Option<Next<'s>>> {
    if plan.body == Body::NONE || plan.known.gets || !copies.iter().any(|copy| copy.with_body) {
        dispatch(&plan.known, copies.iter(), Ok(None));
        return Ok(None);
    }
    let is_here = |plan: &Plan<'_>| plan.filed.is_none() && plan.body == Body::Length(plan.has_come());
    let most = most.min(MOST_HELD);
    if !is_here(plan) && most > 0 && !matches!(plan.body, Body::Length(length) if length > most) {
        let hold = Hold { most, memory: MOST_HELD, otherwise: most, packed: None };
        if let Err(status) = Reused::room().fill(hold_body(client, plan, hold)).await? {
            return Ok(Some(Next::Refuse(status)));
        }
    }
    let body = if plan.has_come() > MOST_HELD || matches!(plan.body, Body::Length(length) if length > MOST_HELD) {
        Err(FULL)
    } else if is_here(plan) {
        let mut body = Vec::with_capacity(plan.has_come() as usize);
        body.extend_from_slice(&plan.held);
        plan.more.iter().for_each(|piece| body.extend_from_slice(piece));
        Ok(Some(Rc::new(body)))
    } else if let Some(room) = Room::take(0) {
        plan.copying = Some(Box::new(Pending { copies, body: Vec::new(), room }));
        dispatch(&plan.known, copies.iter().filter(|copy| !copy.with_body), Ok(None));
        return Ok(None);
    } else {
        Err(BUSY)
    };
    dispatch(&plan.known, copies.iter(), body);
    Ok(None)
}

fn dispatch<'a>(known: &Known, copies: impl Iterator<Item = &'a CopyTo>, body: Result<Option<Rc<Vec<u8>>>, &'static str>) {
    let site = known.setup.config().sites.iter().position(|site| ptr::eq(site, known.site)).unwrap_or(0);
    for copy in copies {
        let body = if copy.with_body { body.clone() } else { Ok(None) };
        let ready = body.and_then(|body| Room::take(body.as_ref().map_or(0, |body| body.len())).map(|room| (body, room)).ok_or(BUSY));
        match ready {
            Ok((body, room)) => {
                let head = like(known, known.method(), |name| has(&ABOUT_BODIES, name));
                let whom = match &copy.who {
                    Beside::Path(path) => {
                        let (path, query) = known.way(path, None, false);
                        Whom::Path(path, query)
                    }
                    Beside::App(area) => Whom::App(area.clone()),
                };
                here().spawn(send(known.setup.clone(), known.visitor.clone(), site, head, known.carried(), whom, body, room));
            }
            Err(why) => fault::say_of_copy(format!("{}: a copy for it was left out: {why}", name(known, &copy.who)), known),
        }
    }
}

/// The path or the address as it was written.
fn name(known: &Known, who: &Beside) -> String {
    let text = match who {
        Beside::Path(path) => path,
        Beside::App(area) => match &area.answer {
            Answer::App(App { to: To::Group(number), .. }) => return known.setup.config().groups[*number].name.clone(),
            Answer::App(App { to: To::Text(text), .. }) => text,
            _ => return String::new(),
        },
    };
    String::from_utf8_lossy(&known.filled(text)).into_owned()
}

#[expect(clippy::too_many_arguments, reason = "the request that it is a copy of may be over before this one is")]
async fn send(
    setup: Rc<Setup>,
    visitor: Visitor,
    site: usize,
    mut head: Text,
    carried: Carried,
    whom: Whom,
    body: Option<Rc<Vec<u8>>>,
    _room: Room,
) {
    head.extend_from_slice(b"\r\n");
    let mut plan = Plan::new(&setup, &visitor, &setup.config().sites[site], Next::Drop);
    let mut fields = http::Fields::new();
    let Some(r) = http::request_again(&head, &mut fields) else { return };
    plan.known.read(&r);
    plan.known.carry_on(carried);
    plan.known.is_copy = true;
    if let Some(body) = body {
        let length = body.len();
        // The head does not say how long it is any more.
        (plan.body, plan.in_chunks, plan.held) = (Body::Length(length as u64), true, Part::shared(body, 0, length));
    }
    plan.next = match &whom {
        Whom::Path(path, query) => {
            plan.known.go_to(path.clone(), query.clone());
            route::set_out(&mut plan.known)
        }
        Whom::App(area) => application(&mut plan.known, area),
    };
    // What goes wrong with the second application is in the log already, and nobody else is told.
    let _ = pattern::alone(pin!(answer(&mut Client::Nobody, &mut plan))).await;
    plan.conclude().await;
    mem::drop(plan);
}
