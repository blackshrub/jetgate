//! Answers that are kept for the next ones who ask for the same.
use super::{
    Client, Plan, Read, Rest, Sender, Shape, Source, codings_for, conclude, fault, forward, is_replaced, prepare_as, send_smaller,
    tell_forms, write_path,
};
use crate::{
    buffers::Kind,
    http::{self, Body, Head, write_field},
    known::{Known, bare},
    part::{Part, Text},
    reuse::Reused,
    route::Next,
    runtime::{self, Bell, give_way, here},
    smaller::{LONGEST, Smaller, Whole, form_of_page, smallest},
};
use cache::{Ask, Coming, Fill, Found, KINDS, Look, More, Settings, Stale, Store, Stored, Which};
use compress::{Coding, Codings, Then};
use config::model::{App, To};
use std::{
    cell::{Cell, OnceCell, RefCell},
    collections::VecDeque,
    io::{self, ErrorKind, Write},
    rc::Rc,
    sync::Arc,
    time::Duration,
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

type Bytes = Rc<dyn AsRef<[u8]>>;
type Pieces = Rc<[Bytes]>;

fn pieces_of(page: &Arc<Stored>) -> Pieces {
    (0..page.pieces().len()).map(|number| Rc::new(Piece(page.clone(), number)) as Bytes).collect()
}

/// What this worker has made of a page, for the next one who asks for it.
#[derive(Default)]
pub struct Made {
    /// The part of the head that is the same for everybody in the block with this number: for the page as it is, and for a smaller form.
    heads: [OnceCell<(usize, Vec<u8>)>; 2],
    /// Whether it can get smaller in that block.
    fits: OnceCell<(usize, bool)>,
    pieces: OnceCell<Pieces>,
    forms: [[OnceCell<Bytes>; 2]; KINDS],
    /// How often this worker has sent a smaller form.
    uses: Cell<u32>,
}

impl Made {
    fn form(&self, page: &Arc<Stored>, which: Which) -> Bytes {
        self.forms[which.kind][usize::from(which.is_better)].get_or_init(|| form_of_page(page, which)).clone()
    }
}

/// How a request goes on that may be answered from a store.
pub enum Way {
    /// It has nothing to do with it.
    Past,
    /// This is the whole answer.
    Here(Text, Body, Part),
    /// It has more pieces than one.
    Long(Pieces, Sender),
    /// The visitor gets a smaller form that has to be made first, or one with other texts in it.
    Made(Whole, Sender),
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

/// The store for the answers of this block.
pub fn store<'s>(known: &Known<'s>) -> Option<&'s Store> {
    let (number, _) = known.setup.ready(known.area).cache.as_ref()?;
    Some(known.setup.store(*number).0)
}

/// The address of a page, always written in the same way.
pub fn address(known: &Known) -> Text {
    let mut key = Text::new();
    let (scheme, port) = if known.is_secure() { ("https://", &b":443"[..]) } else { ("http://", &b":80"[..]) };
    key.extend_from_slice(scheme.as_bytes());
    let host = known.header(b"host").next().filter(|host| !host.is_empty());
    key.extend_from_slice(host.unwrap_or_else(|| known.site.names.first().map_or(b"", |name| bare(name.as_bytes()))));
    key.make_ascii_lowercase();
    if key.ends_with(port) {
        let length = key.len() - port.len();
        key.truncate(length);
    }
    key.extend_from_slice(known.target());
    key
}

/// What tells a page from all others.
pub fn key(known: &Known, app: &App) -> Text {
    if let Some(text) = &known.area.settings.cache.key {
        let mut key = Text::new();
        known.fill(text, &mut key);
        return key;
    }
    let mut key = address(known);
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
    plan.known.store = *number;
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
    let is_usual = page.status() == 200 && known.page_status.is_none() && known.is_plain() && known.area.settings.replace.is_empty();
    let shaped = if is_usual { Ok(usual(known, page, made, age)) } else { reshaped(known, app, page.status(), page.head(), age) };
    let mut sender = match shaped {
        Ok(sender) => sender,
        Err(status) => return Way::Refuse(status),
    };
    let range = sender.range.clone();
    if range.is_empty() {
        return Way::Here(sender.head.take().unwrap_or_else(Text::new), sender.body, Part::EMPTY);
    }
    if sender.changes.is_some() {
        return Way::Made(Whole::Page(page.clone(), store(known).cloned()), sender);
    }
    if !sender.codings.is_empty() {
        let Some(which) = smallest(page.forms(), sender.codings) else {
            return Way::Made(Whole::Page(page.clone(), store(known).cloned()), sender);
        };
        let form = made.map_or_else(|| form_of_page(page, which), |made| made.form(page, which));
        let (length, mut head) = ((*form).as_ref().len(), sender.head.take().unwrap_or_else(Text::new));
        if length > 0 {
            if let Some(store) = store(known).filter(|_| !which.is_better) {
                known.setup.live.improver.look_at_page(made.map(|made| &made.uses), sender.codings, page, store, known);
            }
            sender.tell(known, &mut head, Some(Coding::ALL[which.kind]), Some(length as u64));
            return Way::Here(head, sender.body, Part::shared(form, 0, length));
        }
        // It does not get smaller.
        sender.tell(known, &mut head, None, Some(page.length()));
        (sender.head, sender.codings) = (Some(head), Codings::NONE);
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
    let fits = |smaller: &Smaller| smaller.fits(200, page.head());
    let smaller = ready.smaller.as_ref().filter(|smaller| match made.map(|made| made.fits.get_or_init(|| (block, fits(smaller)))) {
        Some((whose, fits)) if *whose == block => *fits,
        _ => fits(smaller),
    });
    let codings = smaller.map_or(Codings::NONE, |smaller| smaller.wanted(known));
    let is_smaller = !codings.is_empty();
    let start = || {
        let mut head = b"HTTP/1.1 200 OK\r\n".to_vec();
        let dropped = if is_smaller { &ready.dropped_if_smaller } else { &ready.dropped };
        for (name, value) in http::lines(page.head()).filter(|(name, value)| !dropped.takes(name, value, true)) {
            write_field(name, value, &mut head);
        }
        super::tell_charset(&known.area.settings, &mut head);
        if smaller.is_some() {
            tell_forms(ready, true, is_smaller, page.head(), &mut head);
        }
        if !is_smaller && http::values(page.head(), b"accept-ranges").next().is_none() && !ready.dropped.has(b"accept-ranges") {
            head.extend_from_slice(b"accept-ranges: bytes\r\n");
        }
        head
    };
    let mut head = Text::new();
    match made.map(|made| made.heads[usize::from(is_smaller)].get_or_init(|| (block, start()))) {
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
    if let Some(coding) = codings.quickest().filter(|_| known.is_head()) {
        write_field(b"content-encoding", coding.name().as_bytes(), &mut head);
    }
    let length = if known.is_head() { 0 } else { page.length() };
    Sender { head: Some(head), body: Body::Length(length), range: 0..length, at: 0, codings, kind: None, press: None, changes: None }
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
        Way::Long(pieces, sender) => Reused::new(send_all(client, &mut plan.known, pieces, sender)).await?,
        Way::Made(whole, sender) => Reused::new(send_smaller(client, &mut plan.known, whole, sender)).await?,
        Way::Ask(found, key) => return Reused::new(ask(client, plan, app, found, key)).await,
        Way::Refuse(status) => return Ok(Some(Next::Refuse(status))),
    }
    Ok(None)
}

async fn send_all(client: &mut Client<'_>, known: &mut Known<'_>, pieces: Pieces, mut sender: Sender) -> io::Result<()> {
    for piece in &*pieces {
        let length = (**piece).as_ref().len();
        if sender.at + length as u64 <= sender.range.start {
            sender.at += length as u64;
        } else if sender.send(client, known, Part::shared(piece.clone(), 0, length), Then::More).await? {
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
                let is_vain = waited >= VAIN || here().now() - started >= settings.times.answer.as_millis() as u64;
                if let Some(mut page) = ticket.coming(now) {
                    if is_vain || !gets_smaller(&plan.known, &page) {
                        return follow(client, plan, app, page).await;
                    }
                    // Its smaller form is made only once, for all who wait, as soon as the page is complete.
                    let _ = until_complete(&mut page, settings.times.answer).await;
                    (found, waited) = (ticket.again(here().time()), waited + 1);
                    continue;
                }
                if is_vain {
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

/// Whether a visitor wants a smaller form of a page that is still coming.
fn gets_smaller(known: &Known, page: &Coming) -> bool {
    let is_wanted = || codings_for(known, page.status(), page.head()).is_some_and(|codings| !codings.is_empty());
    page.length() <= LONGEST && known.is_plain() && !known.is_head() && is_wanted()
}

async fn until_complete(page: &mut Coming, time: Duration) -> io::Result<()> {
    let mut number = 0;
    loop {
        match page.piece(number) {
            More::Piece(_) => number += 1,
            More::Later => {
                here().limit(time);
                let (call, make) = runtime::call();
                page.on_more(number, make);
                call.wait().await?;
            }
            More::End | More::Broken => return Ok(()),
        }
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
                if sender.send(client, &mut plan.known, Part::shared(Rc::new(piece), 0, length), Then::Pause).await? {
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
            More::End => return sender.send(client, &mut plan.known, Part::EMPTY, Then::Nothing).await.map(|_| None),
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
    (plan.asks_page && r.status == 200 && wants_part).then_some(Read::Again(false))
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
    /// Whether the answer is complete, once nothing more comes, and otherwise what has broken it off.
    end: Cell<Option<bool>>,
    broken: Cell<Option<io::Error>>,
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

    /// Whether `next` has something.
    fn has_more(&self) -> bool {
        self.end.get().is_some() || !self.parts.borrow().is_empty()
    }

    fn finish(&self, result: io::Result<()>) {
        self.end.set(Some(result.is_ok()));
        self.broken.set(result.err());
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
            None => self.end.get().map(|_| Err(self.broken.take().unwrap_or_else(|| ErrorKind::UnexpectedEof.into()))),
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
        queue.is_left.set(true);
        collect(source, fill, queue).await;
        if let Some(e) = taker.0.broken.take() {
            fault::cut(&plan.known, &e);
        }
        return Ok(());
    }
    here().spawn(collect(source, fill, queue));
    let (mut part, mut is_last) = (first, false);
    loop {
        if !is_last && !sender.codings.is_empty() && !taker.0.has_more() {
            // The other task may only need its turn.
            give_way().await;
        }
        let then = if is_last {
            Then::Nothing
        } else if taker.0.has_more() {
            Then::More
        } else {
            Then::Pause
        };
        if sender.send(client, &mut plan.known, part, then).await? {
            return Ok(());
        }
        // The other task has a limit for the application.
        here().unlimited();
        (part, is_last) = taker.0.filled.wait(|| taker.0.next()).await?.inspect_err(|e| fault::cut(&plan.known, e))?;
        plan.known.reply.size += part.len() as u64;
    }
}

/// Takes an answer as fast as it comes, for the store and for the visitor.
async fn collect(mut source: Source, fill: Fill, queue: Rc<Queue>) {
    let (mut fill, mut left) = (Some(fill), None);
    let mut result = Ok(false);
    while let Ok(false) = result {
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
                return;
            }
        }
        result = source.next().await.map(|(part, is_last)| {
            queue.put(add(&mut fill, part));
            is_last
        });
    }
    if let Ok(true) = result {
        if let Some(fill) = fill.take() {
            fill.commit(here().time());
        }
        source.give_back();
    }
    // Whoever waits for the page tries again before this visitor learns that it has broken off.
    drop(fill);
    queue.finish(result.map(|_| ()));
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
                conclude(&setup, number, &mut inspection, plan.known.client, true);
            }
            setup.inspections.borrow_mut().push(inspection);
        }
    });
}
