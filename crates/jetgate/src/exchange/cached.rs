//! Answers that are kept for the next ones who ask for the same.
use super::{Client, Plan, Read, Rest, Sender, Shape, Source, conclude, forward, is_replaced, prepare_as, write_path};
use crate::{
    buffers::Kind,
    http::{self, Body, Head, write_field},
    known::{Known, bare},
    part::{Part, Text},
    reuse::Reused,
    route::Next,
    runtime::{self, Bell, here},
};
use cache::{Ask, Coming, Fill, Found, Look, More, Settings, Stale, Stored};
use config::model::{App, To};
use std::{
    cell::{Cell, OnceCell, RefCell},
    collections::VecDeque,
    io::{self, ErrorKind, Write},
    rc::Rc,
    sync::Arc,
};

/// More of an answer than this does not wait for a slow visitor, unless it is kept anyway.
const AHEAD: usize = 128 * 1024;
/// Whoever has waited for this many others in vain asks the application itself.
const VAIN: u32 = 2;

/// A piece of a page. The page counts as used until all of it has left.
struct Piece(Arc<Stored>, usize);

impl AsRef<[u8]> for Piece {
    fn as_ref(&self) -> &[u8] {
        &self.0.pieces()[self.1]
    }
}

type Pieces = Rc<[Rc<dyn AsRef<[u8]>>]>;

fn pieces_of(page: &Arc<Stored>) -> Pieces {
    (0..page.pieces().len()).map(|number| Rc::new(Piece(page.clone(), number)) as Rc<dyn AsRef<[u8]>>).collect()
}

/// What this worker has made of a page, for the next one who asks for it.
#[derive(Default)]
pub struct Made {
    /// The part of the head that is the same for everybody in the block with this number.
    head: OnceCell<(usize, Vec<u8>)>,
    pieces: OnceCell<Pieces>,
}

/// How a request goes on that may be answered from a store.
pub enum Way {
    /// It has nothing to do with it.
    Past,
    /// This is the whole answer.
    Here(Text, Body, Part),
    /// It has more pieces than one.
    Long(Pieces, Sender),
    /// The store wants something to be done first. The text is the key of the page.
    Ask(Found, Text),
    Refuse(u16),
}

/// The number of the store that an answer may go into, and how it is kept there.
pub fn store_for<'s>(plan: &Plan<'s>) -> Option<&'s (usize, Arc<Settings>)> {
    let known = &plan.known;
    let is_meant = (known.gets || plan.body == Body::NONE) && plan.upgrade.is_none() && matches!(known.method(), b"GET" | b"HEAD");
    known.setup.ready(known.area).cache.as_ref().filter(|_| is_meant)
}

/// What tells a page from all others.
fn key(known: &Known, app: &App) -> Text {
    let mut key = Text::new();
    if let Some(text) = &known.area.settings.cache.key {
        known.fill(text, &mut key);
        return key;
    }
    let (scheme, port) = if known.visitor.secure.is_some() { ("https://", &b":443"[..]) } else { ("http://", &b":80"[..]) };
    key.extend_from_slice(scheme.as_bytes());
    let host = known.header(b"host").next().filter(|host| !host.is_empty());
    key.extend_from_slice(host.unwrap_or_else(|| known.site.names.first().map_or(b"", |name| bare(name.as_bytes()))));
    key.make_ascii_lowercase();
    if key.ends_with(port) {
        let length = key.len() - port.len();
        key.truncate(length);
    }
    key.extend_from_slice(known.target());
    key.push(b'\n');
    // Another application has another answer, and so has the same one for another path.
    match &app.to {
        To::Group(number) => key.extend_from_slice(known.setup.config().groups[*number].name.as_bytes()),
        To::Text(text) => known.fill(text, &mut key),
    }
    if app.path.is_some() || known.is_rewritten {
        key.push(b'\n');
        write_path(known, app, &mut key);
    }
    key
}

/// Looks for the answer in the store.
pub fn look<'s>(plan: &mut Plan<'s>, app: &'s App) -> Way {
    (plan.fill, plan.old, plan.asks_page, plan.known.cache) = (None, None, false, "");
    let Some((number, settings)) = store_for(plan) else { return Way::Past };
    let known = &plan.known;
    let setup = known.setup;
    let holds = |texts: &[config::value::Text]| texts.iter().any(|text| known.holds(text));
    let (is_skipped, is_left_out) = (holds(&known.area.settings.cache.skip), holds(&setup.ready(known.area).left_out));
    if is_skipped && is_left_out {
        plan.known.cache = "BYPASS";
        return Way::Past;
    }
    setup.tidy();
    let ((store, near), key, now) = (setup.store(*number), key(known, app), here().time());
    let ask = Ask { method: if known.is_head() { "HEAD" } else { "GET" }, key: &key, head: known.lines(), settings };
    if is_skipped {
        let fill = store.pass(&ask, now);
        plan.known.cache = "BYPASS";
        return Way::Ask(Found::Fetch(fill), key);
    }
    match near.find(store, &ask, now) {
        Look::Near(held) => {
            plan.known.cache = "HIT";
            at_hand(plan, app, &held.page, Some(&held.more))
        }
        Look::Far(Found::Fresh(page)) => {
            plan.known.cache = "HIT";
            at_hand(plan, app, &page, None)
        }
        // What this visitor gets from the application is not for others, so nobody should wait for it.
        Look::Far(Found::Stale(page) | Found::Renew { old: page, usable: true, .. }) if is_left_out => {
            plan.known.cache = "STALE";
            at_hand(plan, app, &page, None)
        }
        Look::Far(_) if is_left_out => {
            plan.known.cache = "MISS";
            Way::Past
        }
        Look::Far(found) => Way::Ask(found, key),
    }
}

/// Answers with a page from the store.
pub fn at_hand(plan: &mut Plan, app: &App, page: &Arc<Stored>, made: Option<&Made>) -> Way {
    let (known, age) = (&mut plan.known, page.age(here().time()));
    let is_usual = page.status() == 200 && known.page_status.is_none() && known.is_plain();
    let shaped = if is_usual { Ok(usual(known, page, made, age)) } else { reshaped(known, app, page.status(), page.head(), age) };
    let mut sender = match shaped {
        Ok(sender) => sender,
        Err(status) => return Way::Refuse(status),
    };
    let range = sender.range.clone();
    if range.is_empty() {
        return Way::Here(sender.head.take().unwrap_or_else(Text::new), sender.body, Part::EMPTY);
    }
    let pieces = made.map_or_else(|| pieces_of(page), |made| made.pieces.get_or_init(|| pieces_of(page)).clone());
    let mut start = 0;
    for piece in &*pieces {
        let end = start + (**piece).as_ref().len() as u64;
        if range.start < end {
            if range.end > end {
                break;
            }
            let part = Part::shared(piece.clone(), (range.start - start) as usize, (range.end - start) as usize);
            return Way::Here(sender.head.take().unwrap_or_else(Text::new), sender.body, part);
        }
        start = end;
    }
    Way::Long(pieces, sender)
}

/// A page for somebody who wants all of it, as nearly everybody does.
fn usual(known: &mut Known, page: &Stored, made: Option<&Made>, age: u64) -> Sender {
    let (ready, block) = (known.setup.ready(known.area), known.area.number);
    let start = || {
        let mut head = b"HTTP/1.1 200 OK\r\n".to_vec();
        for (name, value) in http::lines(page.head()).filter(|(name, _)| !ready.dropped.has(name)) {
            write_field(name, value, &mut head);
        }
        if http::values(page.head(), b"accept-ranges").next().is_none() && !ready.dropped.has(b"accept-ranges") {
            head.extend_from_slice(b"accept-ranges: bytes\r\n");
        }
        head
    };
    let mut head = Text::new();
    match made.map(|made| made.head.get_or_init(|| (block, start()))) {
        Some((whose, start)) if *whose == block => head.extend_from_slice(start),
        _ => head.extend_from_slice(&start()),
    }
    if !ready.dropped.has(b"age") {
        let _ = write!(head, "age: {age}\r\n");
    }
    if ready.wants_reply {
        known.reply.lines = page.head().to_vec();
    }
    super::add_lines(known, 200, false, &mut head);
    let length = if known.is_head() { 0 } else { page.length() };
    Sender { head: Some(head), body: Body::Length(length), range: 0..length, at: 0 }
}

/// A page for everybody else, as if the application had just sent it.
fn reshaped(known: &mut Known, app: &App, status: u16, lines: &[u8], age: u64) -> Result<Sender, u16> {
    if known.setup.ready(known.area).wants_reply {
        known.reply.lines = lines.to_vec();
    }
    let mut text = Text::new();
    let _ = write!(text, "HTTP/1.1 {status} {}\r\n", http::reason(status));
    text.extend_from_slice(lines);
    text.extend_from_slice(b"\r\n");
    let mut fields = http::Fields::new();
    let Head::Ok(r) = http::response(&text, false, &mut fields) else { return Err(502) };
    if is_replaced(known, &r) {
        return Err(status);
    }
    Shape { is_page: true, is_kept: true, age: Some(age) }.apply(known, app, &r)
}

/// Goes the way that was found. Returns what is to be done instead if that does not work.
pub async fn go<'s>(client: &mut Client<'_>, plan: &mut Plan<'s>, app: &'s App, way: Way) -> io::Result<Option<Next<'s>>> {
    match way {
        Way::Past => return forward(client, plan, app).await,
        Way::Here(head, body, part) => client.answer(head, body, part, true).await?,
        // Most requests need none of this, so they should not carry the memory for it.
        Way::Long(pieces, sender) => Reused::new(send_all(client, pieces, sender)).await?,
        Way::Ask(found, key) => return Reused::new(ask(client, plan, app, found, key)).await,
        Way::Refuse(status) => return Ok(Some(Next::Refuse(status))),
    }
    Ok(None)
}

async fn send_all(client: &mut Client<'_>, pieces: Pieces, mut sender: Sender) -> io::Result<()> {
    for piece in &*pieces {
        let length = (**piece).as_ref().len();
        if sender.at + length as u64 <= sender.range.start {
            sender.at += length as u64;
        } else if sender.send(client, Part::shared(piece.clone(), 0, length), false).await? {
            break;
        }
    }
    Ok(())
}

/// Does what the store wants before there is an answer.
async fn ask<'s>(client: &mut Client<'_>, plan: &mut Plan<'s>, app: &'s App, mut found: Found, key: Text) -> io::Result<Option<Next<'s>>> {
    let (settings, started) = (plan.settings(), here().now());
    let mut waited = 0;
    loop {
        let (page, what) = match found {
            Found::Fresh(page) => (page, "HIT"),
            Found::Stale(page) => (page, "UPDATING"),
            Found::Renew { old, usable: true, fill } if !plan.known.gets => {
                renew(&plan.known, key, old.clone(), fill);
                (old, "STALE")
            }
            Found::Renew { old, fill, .. } => {
                plan.known.cache = "EXPIRED";
                (plan.old, plan.fill, plan.asks_page) = (Some(old), Some(fill), true);
                return forward(client, plan, app).await;
            }
            Found::Fetch(fill) => {
                if plan.known.cache.is_empty() {
                    plan.known.cache = "MISS";
                }
                plan.asks_page = fill.is_likely();
                // An answer to HEAD has no body that could be kept.
                plan.fill = (plan.asks_page || !plan.known.is_head()).then_some(fill);
                return forward(client, plan, app).await;
            }
            Found::Wait(mut ticket) => {
                here().limit(settings.cache.together.unwrap_or_default());
                let (call, make) = runtime::call();
                ticket.on_news(make);
                let has_news = call.wait().await.is_ok();
                let now = here().time();
                if let Some(page) = ticket.coming(now) {
                    return follow(client, plan, app, page).await;
                }
                if waited >= VAIN || here().now() - started >= settings.times.answer.as_millis() as u64 {
                    plan.known.cache = "MISS";
                    return forward(client, plan, app).await;
                }
                // If it takes too long, one of those who wait tries again, and the others wait for that one.
                found = ticket.again(now);
                waited += u32::from(has_news);
                continue;
            }
        };
        plan.known.cache = what;
        return Ok(Some(Next::Stored(page, app)));
    }
}

/// Sends a page that another visitor has asked for, while it comes in.
async fn follow<'s>(client: &mut Client<'_>, plan: &mut Plan<'s>, app: &'s App, mut page: Coming) -> io::Result<Option<Next<'s>>> {
    plan.known.cache = "HIT";
    let age = page.age(here().time());
    let mut sender = match reshaped(&mut plan.known, app, page.status(), page.head(), age) {
        Ok(sender) => sender,
        Err(status) => return Ok(Some(Next::Refuse(status))),
    };
    let mut number = 0;
    loop {
        match page.piece(number) {
            More::Piece(piece) => {
                let length = piece.len();
                if sender.send(client, Part::shared(Rc::new(piece), 0, length), false).await? {
                    return Ok(None);
                }
                number += 1;
            }
            More::Later => {
                here().limit(plan.settings().times.answer);
                let (call, make) = runtime::call();
                page.on_more(number, make);
                call.wait().await?;
            }
            More::End => return sender.send(client, Part::EMPTY, true).await.map(|_| None),
            More::Broken => return Err(ErrorKind::UnexpectedEof.into()),
        }
    }
}

/// Asks the store about the head of an answer. Returns what is done if the visitor does not get this answer.
pub fn read<'s>(plan: &mut Plan<'s>, app: &'s App, r: &http::Response, bytes: &[u8], is_whole: bool) -> Option<Read<'s>> {
    let (mut fill, now) = (plan.fill.take()?, here().time());
    if r.status >= 400
        && let Some(page) = fill.fall_back(Stale::Status(r.status), now)
    {
        plan.known.cache = "STALE";
        return Some(Read::Stop(Next::Stored(page, app), is_whole));
    }
    let start = bytes.iter().position(|&c| c == b'\n').map_or(0, |end| end + 1);
    let lines = &bytes[start..r.head_len];
    if r.status == 304 && plan.old.is_some() {
        plan.known.cache = "REVALIDATED";
        return fill.refresh(lines, now).map(|page| Read::Stop(Next::Stored(page, app), is_whole));
    }
    let known = &plan.known;
    if known.area.settings.cache.leave_out.iter().any(|text| known.holds(text)) {
        fill.refuse();
    } else if fill.head(r.status, lines, now) {
        plan.fill = Some(fill);
        return None;
    }
    // A part of an answer that is not kept can only come from the application.
    let wants_part = known.method() == b"GET" && known.header(b"range").next().is_some();
    (plan.asks_page && r.status == 200 && wants_part).then_some(Read::Again)
}

/// Keeps an answer that is here as a whole.
pub fn keep(mut fill: Fill, body: &[u8]) {
    let now = here().time();
    if body.is_empty() || fill.piece(body.into(), now) {
        fill.commit(now);
    }
}

/// Adds a part to the page that is kept. Returns it in a form that does not hold on to a buffer of the kernel.
pub fn add(fill: &mut Option<Fill>, part: Part) -> Part {
    let Some(page) = fill.as_mut().filter(|_| !part.is_empty()) else { return part };
    let (bytes, length) = (Arc::<[u8]>::from(&*part), part.len());
    if !page.piece(bytes.clone(), here().time()) {
        *fill = None;
        return part;
    }
    Part::shared(Rc::new(bytes), 0, length)
}

/// What has come for a visitor and is not on its way yet.
#[derive(Default)]
struct Queue {
    parts: RefCell<VecDeque<Part>>,
    waiting: Cell<usize>,
    /// Whether the answer is complete, once nothing more comes.
    end: Cell<Option<bool>>,
    /// The visitor does not want more of it.
    is_left: Cell<bool>,
    filled: Bell,
    emptied: Bell,
}

impl Queue {
    fn put(&self, part: Part) {
        if !part.is_empty() && !self.is_left.get() {
            self.waiting.set(self.waiting.get() + part.len());
            self.parts.borrow_mut().push_back(part);
            self.filled.ring();
        }
    }

    fn finish(&self, is_whole: bool) {
        self.end.set(Some(is_whole));
        self.filled.ring();
    }

    /// The next part, and whether it is the last one. An error if the application has broken off.
    fn next(&self) -> Option<io::Result<(Part, bool)>> {
        let part = self.parts.borrow_mut().pop_front();
        let is_last = self.end.get() == Some(true) && self.parts.borrow().is_empty();
        match part {
            Some(part) => {
                self.waiting.set(self.waiting.get() - part.len());
                self.emptied.ring();
                Some(Ok((part, is_last)))
            }
            None if is_last => Some(Ok((Part::EMPTY, true))),
            None => self.end.get().map(|_| Err(ErrorKind::UnexpectedEof.into())),
        }
    }
}

/// The visitor's side of it.
struct Taker(Rc<Queue>);

impl Drop for Taker {
    fn drop(&mut self) {
        self.0.is_left.set(true);
        self.0.parts.borrow_mut().clear();
        self.0.emptied.ring();
    }
}

/// Passes on a long answer while it goes into the store. The application does not have to wait for a slow visitor, and neither do others
/// who want the same page.
pub async fn pass_on(
    client: &mut Client<'_>,
    plan: &mut Plan<'_>,
    source: Source,
    fill: Fill,
    mut sender: Sender,
    first: Part,
) -> io::Result<()> {
    source.link.kind.set(Kind::Long);
    let queue = Rc::new(Queue::default());
    let taker = Taker(queue.clone());
    if matches!(client, Client::Nobody) {
        drop(taker);
        collect(source, fill, queue).await;
        return Ok(());
    }
    here().spawn(collect(source, fill, queue));
    let mut is_over = sender.send(client, first, false).await?;
    while !is_over {
        // The other task has a limit for the application.
        here().unlimited();
        let (part, is_last) = taker.0.filled.wait(|| taker.0.next()).await??;
        plan.known.reply.size += part.len() as u64;
        is_over = sender.send(client, part, is_last).await?;
    }
    Ok(())
}

/// Takes an answer as fast as it comes, for the store and for the visitor.
async fn collect(mut source: Source, fill: Fill, queue: Rc<Queue>) {
    let (mut fill, mut left) = (Some(fill), None);
    let mut is_whole = false;
    while !is_whole {
        if fill.is_none() {
            // It is not kept after all, so the visitor says how fast it goes.
            here().unlimited();
            let has_room = || (queue.is_left.get() || queue.waiting.get() <= AHEAD).then_some(());
            if queue.emptied.wait(has_room).await.is_err() || queue.is_left.get() {
                return;
            }
        }
        if queue.is_left.get() && !matches!(source.rest, Rest::Left(_)) {
            // Nobody knows whether it will ever end, so there is a limit once nobody listens.
            let since = *left.get_or_insert_with(|| here().now());
            if here().now() - since > source.time.as_millis() as u64 {
                break;
            }
        }
        let Ok((part, is_last)) = source.next().await else { break };
        queue.put(add(&mut fill, part));
        is_whole = is_last;
    }
    if is_whole {
        if let Some(fill) = fill.take() {
            fill.commit(here().time());
        }
        source.give_back();
    }
    // Whoever waits for the page tries again before this visitor learns that it has broken off.
    drop(fill);
    queue.finish(is_whole);
}

/// Fetches a page again while visitors still get the old one.
fn renew(known: &Known, key: Text, old: Arc<Stored>, fill: Fill) {
    let (setup, visitor, head) = (known.setup.clone(), known.visitor.clone(), known.head.to_vec());
    here().spawn(async move {
        let mut plan = {
            let mut fields = http::Fields::new();
            let Some(r) = http::request_again(&head, &mut fields) else { return };
            prepare_as(&setup, &visitor, &r, true)
        };
        if let Next::Forward(app) = plan.next
            && store_for(&plan).is_some()
            && self::key(&plan.known, app)[..] == key[..]
        {
            (plan.fill, plan.old, plan.asks_page) = (Some(fill), Some(old), true);
            // If that fails, there is still the old page, and the next visitor who asks for it tries again.
            let _ = forward(&mut Client::Nobody, &mut plan, app).await;
        }
        if let Some((number, mut inspection)) = plan.inspection.take() {
            if plan.is_judged {
                conclude(&setup, number, &mut inspection, plan.known.client);
            }
            setup.inspections.borrow_mut().push(inspection);
        }
    });
}
