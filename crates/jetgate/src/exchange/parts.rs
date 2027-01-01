//! Large files in the cache. They are kept in parts of the same size, each of them a page of its own. So a file neither has to fit into
//! memory as a whole, nor is all of it fetched for somebody who wants the middle of it.
//!
//! Under the key of the file stands only what says which parts belong to it. That is the one page with a time: a part is right for as long
//! as somebody can name it. A new version of the file has a new name for its parts, so nobody finds the old ones any more.
use super::{
    Answer, Changes, Client, Plan, Read, Sender, Source, ahead,
    cached::{add, key, pieces_of, renew, reshaped, store},
    forward, replace,
};
use crate::{
    http::{self, Body, write_field},
    known::Known,
    part::{Part, Text},
    reuse::Reused,
    route::Next,
    runtime::{self, here},
    smaller::LONGEST,
    spool,
};
use cache::{Ask, Coming, Found, More, Settings, Stored};
use compress::Then;
use config::model::{App, Dialect};
use std::{
    future::ready,
    io::{self, ErrorKind, Write},
    iter,
    rc::Rc,
    str,
    sync::Arc,
};

/// Servers of a group can know the same file under different names. So a part is asked for more than once before the file counts as changed.
const TRIES: u32 = 3;

/// The bytes of a file that the application is asked for.
pub struct Section {
    from: u64,
    /// The last one of them.
    last: u64,
    /// The file. None: nobody knows it yet, and this is its start.
    of: Option<Arc<Stored>>,
    /// The visitor who gets them right away. They go into the store otherwise.
    to: Option<Sender>,
}

impl Section {
    /// The headers of a request for them.
    pub fn headers(&self) -> impl Iterator<Item = (&'static [u8], Vec<u8>)> {
        let range = format!("bytes={}-{}", self.from, self.last).into_bytes();
        let name = self.of.as_ref().and_then(|file| version(file.etag(), file.last_modified()));
        iter::once((&b"range"[..], range)).chain(name.map(|name| (&b"if-range"[..], name.to_vec())))
    }
}

/// What an application has said to that.
pub enum Said<'s> {
    /// The same as to everybody.
    Page,
    /// The start of a page. An answer with all of it would have had this head. The number is there if more of it is left.
    Start(Text, Option<u64>),
    Done(Read<'s>),
}

/// How large the parts are here, and how they are kept.
fn parts<'s>(known: &Known<'s>) -> Option<&'s (u64, Arc<Settings>)> {
    known.setup.ready(known.area).parts.as_ref()
}

/// The same for an application that has a way to say which part it wants.
fn parts_of<'s>(known: &Known<'s>, app: &App) -> Option<&'s (u64, Arc<Settings>)> {
    parts(known).filter(|_| app.fcgi().is_none_or(|fcgi| fcgi.dialect != Dialect::Memcached))
}

/// What tells one version of a file from all others. A weak tag does not: two files that are nearly the same can have it.
fn version<'a>(etag: Option<&'a [u8]>, changed: Option<&'a [u8]>) -> Option<&'a [u8]> {
    etag.filter(|etag| !etag.starts_with(b"W/")).or(changed)
}

fn version_in<'a>(r: &'a http::Response) -> Option<&'a [u8]> {
    version(r.header(b"etag"), r.header(b"last-modified"))
}

/// The first and the last byte that an answer has, and how many there are in all. None if it is no part, or has not what it says.
fn bytes_in(r: &http::Response) -> Option<(u64, u64, u64)> {
    let named = str::from_utf8(r.header(b"content-range").filter(|_| r.status == 206)?).ok()?.trim().strip_prefix("bytes ")?;
    let (range, total) = named.split_once('/')?;
    let (from, last) = range.split_once('-')?;
    let (from, last, total) = (from.parse::<u64>().ok()?, last.parse::<u64>().ok()?, total.parse::<u64>().ok()?);
    (from <= last && last < total && r.body == Body::Length(last - from + 1)).then_some((from, last, total))
}

/// Whether a page is needed as a whole: the texts in it change on the way, the rules read more of it than its first part, or it is made smaller once
/// for all who come.
fn is_needed_whole(known: &Known, r: &http::Response, total: u64) -> bool {
    let is_read_on = || {
        let limit = known.area.settings.rules.map_or(0, |rules| known.setup.firewall(rules).0.program.settings.response_limit);
        parts(known).is_some_and(|(size, _)| *size < limit as u64) && replace::is_for_rules(known, r)
    };
    let is_kept_smaller = || {
        let smaller = known.setup.ready(known.area).smaller.as_ref();
        total <= LONGEST && store(known).is_some_and(|store| store.takes(total)) && smaller.is_some_and(|smaller| smaller.fits(200, r))
    };
    Changes::new(known, 200, r).is_some() || is_read_on() || is_kept_smaller()
}

/// The lines of a head without the one that says how long the page is.
pub fn but_length(lines: &[u8]) -> Vec<u8> {
    let mut rest = Vec::with_capacity(lines.len());
    let others = http::lines(lines).filter(|(name, _)| !name.eq_ignore_ascii_case(b"content-length"));
    others.for_each(|(name, value)| write_field(name, value, &mut rest));
    rest
}

/// The start of a page that is not in the store. Whatever is larger is kept in parts.
pub fn start(known: &Known, app: &App) -> Option<Box<Section>> {
    let (size, _) = parts_of(known, app)?;
    Some(Box::new(Section { from: 0, last: size - 1, of: None, to: None }))
}

/// Whether this answer, which cannot be kept as it is, belongs to a file that can be kept in parts.
pub fn may_come_in_parts(known: &Known, app: &App, r: &http::Response) -> bool {
    let Some(((size, _), store)) = parts_of(known, app).zip(store(known)) else { return false };
    let total = match (bytes_in(r), r.body) {
        (Some((_, _, total)), _) => total,
        (None, Body::Length(length)) if r.status == 200 && !store.takes(length) => {
            r.header(b"accept-ranges").filter(|how| how.eq_ignore_ascii_case(b"bytes")).map_or(0, |_| length)
        }
        _ => 0,
    };
    total > *size && version_in(r).is_some() && !is_needed_whole(known, r, total)
}

/// Reads the head of an answer if only some bytes were asked for.
pub fn read<'s>(plan: &mut Plan<'s>, app: &'s App, r: &http::Response, is_whole: bool) -> Said<'s> {
    let Some(mut section) = plan.section.take() else { return Said::Page };
    match section.of.take() {
        None => read_start(&plan.known, r, section.last),
        Some(page) => Said::Done(read_part(plan, app, r, is_whole, *section, page)),
    }
}

fn read_start<'s>(known: &Known, r: &http::Response, wanted: u64) -> Said<'s> {
    if !matches!(r.status, 206 | 416) {
        return Said::Page;
    }
    // Some know no part of an empty file, or say nothing about its version.
    let as_a_whole = Said::Done(Read::Again(true));
    let Some((0, last, total)) = bytes_in(r) else { return as_a_whole };
    let is_all = last + 1 == total;
    if !is_all && (last != wanted || version_in(r).is_none() || is_needed_whole(known, r, total)) {
        return as_a_whole;
    }
    let mut head = Text::new();
    head.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
    let is_own = |name: &[u8]| [&b"content-range"[..], b"content-length"].iter().any(|own| name.eq_ignore_ascii_case(own));
    r.headers.iter().filter(|(name, _)| !is_own(name)).for_each(|(name, value)| write_field(name, value, &mut head));
    let _ = write!(head, "content-length: {total}\r\n\r\n");
    Said::Start(head, (!is_all).then_some(total))
}

/// Looks whether these are the bytes that were asked for, and of the same version.
fn read_part<'s>(plan: &mut Plan<'s>, app: &App, r: &http::Response, is_whole: bool, section: Section, page: Arc<Stored>) -> Read<'s> {
    let Section { from, last, to, .. } = section;
    let is_same = |said: Option<&[u8]>, own: Option<&[u8]>| said.is_none() || said == own;
    let is_kin = is_same(r.header(b"etag"), page.etag()) && is_same(r.header(b"last-modified"), page.last_modified());
    let file = File::read(page, &key(&plan.known, app));
    let is_right = is_kin && file.as_ref().is_some_and(|file| bytes_in(r) == Some((from, last, file.total)));
    let length = last - from + 1;
    let sender = match to {
        Some(sender) if is_right => sender,
        Some(sender) => {
            // The visitor is the first to learn that the file is another one now, or gone.
            if let Some((store, file)) = store(&plan.known).zip(file).filter(|_| r.status < 500) {
                store.purge(&file.key);
            }
            return if sender.head.is_some() { Read::Again(false) } else { Read::Stop(Next::Refuse(502), is_whole) };
        }
        None => {
            let lines = format!("content-length: {length}\r\n");
            if !is_right || !plan.fill.as_mut().is_some_and(|fill| fill.head(200, lines.as_bytes(), here().time())) {
                plan.fill = None;
                return Read::Stop(Next::Refuse(502), is_whole);
            }
            Sender { body: r.body, range: 0..length, ..Sender::NOBODY }
        }
    };
    let ahead = if is_whole { 0 } else { ahead::wanted(plan.settings(), r) };
    Read::Answer(Reused::room().fill(Answer::with(sender, r, ahead)))
}

/// A file in the store.
struct File {
    page: Arc<Stored>,
    key: Vec<u8>,
    /// Which parts are its own. No other file has this number, nor another version of this one.
    number: u128,
    size: u64,
    total: u64,
}

impl File {
    fn read(page: Arc<Stored>, key: &[u8]) -> Option<Self> {
        let mut numbers = str::from_utf8(page.pieces().first()?).ok()?.split(' ');
        let number = numbers.next()?.parse().ok()?;
        let mut next = || numbers.next()?.parse::<u64>().ok().filter(|&number| number > 0);
        let (size, total) = (next()?, next()?);
        Some(Self { page, key: key.to_vec(), number, size, total })
    }

    fn note(number: u128, size: u64, total: u64) -> String {
        format!("{number} {size} {total}")
    }

    /// The key of a part.
    fn name(key: &[u8], number: u128, place: u64) -> Vec<u8> {
        [key, format!("\npart {place} of {number}").as_bytes()].concat()
    }

    fn part(&self, place: u64) -> Section {
        let from = place * self.size;
        Section { from, last: (from + self.size).min(self.total) - 1, of: Some(self.page.clone()), to: None }
    }

    /// The lines of an answer with all of it.
    fn lines(&self) -> Vec<u8> {
        let mut lines = but_length(self.page.head());
        write_field(b"content-length", self.total.to_string().as_bytes(), &mut lines);
        lines
    }
}

/// The first part of a large file is here, or coming in. Notes where its parts are from now on, and has this one kept. The visitor gets it
/// from there, like everybody else.
pub fn begin<'s>(
    plan: &mut Plan<'s>,
    app: &'s App,
    mut source: Source,
    part: Part,
    is_last: bool,
    total: u64,
    speed: Option<u64>,
) -> Next<'s> {
    let (known, now) = (&plan.known, here().time());
    let setup = known.setup;
    let (Some(mut fill), Some(store), Some((size, settings)), Ok(number)) =
        (plan.fill.take(), store(known), parts(known), spool::random().map(u128::from_ne_bytes))
    else {
        return Next::Refuse(502);
    };
    let key = key(known, app);
    let name = File::name(&key, number, 0);
    // It has to be on its way before anybody looks for it.
    let found = match store.find(&Ask { method: "GET", key: &name, head: b""[..].into(), settings }, now) {
        Found::Behind(fill) => fill.arrive(None, now),
        found => found,
    };
    let lines = format!("content-length: {size}\r\n");
    let mut first = if let Found::Fetch(fill) = found { Some(fill) } else { None };
    first = first.and_then(|mut fill| fill.head(200, lines.as_bytes(), now).then_some(fill));
    let note = File::note(number, *size, total);
    let page = if fill.piece(note.as_bytes().into(), now) { fill.commit(now) } else { None };
    // Without room for it, or if somebody has taken it out in the meantime, the visitor asks once more.
    let Some(page) = page else { return Next::Forward(app) };
    drop(add(&mut first, part));
    if is_last {
        source.give_back();
        first.and_then(|fill| fill.commit(now));
    } else if first.is_some() {
        source.learner = None;
        let folder = setup.live.temporary.clone();
        here().spawn(async move { drop(ahead::finish(source, first, &folder).await) });
    }
    Next::Stored(page, app, speed)
}

/// What there is of a part.
enum Got {
    Page(Arc<Stored>),
    Coming(Coming),
}

/// Gets a part out of the store, and has it fetched before if it is not there. None: it does not come in.
async fn get(plan: &Plan<'_>, file: &File, place: u64) -> Option<Got> {
    let known = &plan.known;
    let (store, (_, settings)) = (store(known)?, parts(known)?);
    let name = File::name(&file.key, file.number, place);
    let ask = Ask { method: "GET", key: &name, head: b""[..].into(), settings };
    let (mut tries, started) = (0, here().now());
    let mut found = store.find(&ask, here().time());
    loop {
        found = match found {
            Found::Fresh(page) | Found::Stale(page) | Found::Renew { old: page, .. } => return Some(Got::Page(page)),
            Found::Fetch(fill) => {
                tries += 1;
                if tries > TRIES {
                    return None;
                }
                renew(known, &file.key, None, ready(Some(fill)), Some(Box::new(file.part(place))));
                store.find(&ask, here().time())
            }
            Found::Behind(fill) => {
                let page = match &known.setup.live.depots[known.store] {
                    Some(depot) => depot.fetch(&name, b"").await,
                    None => None,
                };
                fill.arrive(page, here().time())
            }
            Found::Wait(mut ticket) => {
                here().limit(settings.together.unwrap_or_default());
                let (call, make) = runtime::call();
                ticket.on_news(make);
                let _ = call.wait().await;
                let now = here().time();
                if let Some(page) = ticket.coming(now) {
                    return Some(Got::Coming(page));
                }
                if here().now() - started >= plan.settings().times.answer.as_millis() as u64 {
                    return None;
                }
                ticket.again(now)
            }
        };
    }
}

/// Has a part fetched that somebody will want soon.
fn prepare(known: &Known, file: &File, place: u64) {
    let (Some(store), Some((_, settings))) = (store(known), parts(known)) else { return };
    let name = File::name(&file.key, file.number, place);
    let section = Some(Box::new(file.part(place)));
    match store.find(&Ask { method: "GET", key: &name, head: b""[..].into(), settings }, here().time()) {
        Found::Fetch(fill) => renew(known, &file.key, None, ready(Some(fill)), section),
        Found::Behind(fill) => {
            let depot = known.setup.live.depots[known.store].clone();
            let from_disk = async move {
                let page = depot?.fetch(&name, b"").await;
                if let Found::Fetch(fill) = fill.arrive(page, here().time()) { Some(fill) } else { None }
            };
            renew(known, &file.key, None, from_disk, section);
        }
        _ => {}
    }
}

/// Answers with a file that is kept in parts.
pub async fn send<'s>(client: &mut Client<'_>, plan: &mut Plan<'s>, app: &'s App, page: Arc<Stored>) -> io::Result<Option<Next<'s>>> {
    let (key, age) = (key(&plan.known, app), page.age(here().time()));
    let Some(file) = File::read(page, &key).filter(|_| parts(&plan.known).is_some()) else {
        // Files are not kept in parts here any more.
        store(&plan.known).map(|store| store.purge(&key));
        return Ok(Some(Next::Forward(app)));
    };
    client.hold(false);
    let mut sender = match reshaped(&mut plan.known, app, 200, &file.lines(), age, None) {
        Ok(sender) if sender.changes.is_none() => sender,
        // The texts in it change here since a short while ago.
        Ok(_) => {
            store(&plan.known).map(|store| store.purge(&key));
            return Ok(Some(Next::Forward(app)));
        }
        Err(status) => return Ok(Some(Next::Refuse(status))),
    };
    if sender.range.is_empty() {
        return sender.send(client, &mut plan.known, Part::EMPTY, Then::Nothing).await.map(|_| None);
    }
    let (first, last) = (sender.range.start / file.size, (sender.range.end - 1) / file.size);
    sender.at = first * file.size;
    for place in first..=last {
        let got = get(plan, &file, place).await;
        if place < last && got.is_some() {
            prepare(&plan.known, &file, place + 1);
        }
        let is_done = match got {
            Some(Got::Page(page)) => send_page(client, plan, &page, &mut sender).await?,
            Some(Got::Coming(page)) => follow(client, plan, page, &mut sender).await?,
            None => None,
        };
        match is_done {
            Some(true) => return Ok(None),
            Some(false) => {}
            None => return straight(client, plan, app, file, sender).await,
        }
    }
    Err(ErrorKind::UnexpectedEof.into())
}

/// Sends a part that is here. Returns whether the visitor has everything now.
async fn send_page(client: &mut Client<'_>, plan: &mut Plan<'_>, page: &Arc<Stored>, sender: &mut Sender) -> io::Result<Option<bool>> {
    for piece in &*pieces_of(page) {
        let length = piece.bytes().len();
        if sender.send(client, &mut plan.known, Part::shared(piece.clone(), 0, length), Then::More).await? {
            return Ok(Some(true));
        }
    }
    Ok(Some(false))
}

/// The same for one that is still coming in. Nothing if it has broken off.
async fn follow(client: &mut Client<'_>, plan: &mut Plan<'_>, mut page: Coming, sender: &mut Sender) -> io::Result<Option<bool>> {
    let mut number = 0;
    loop {
        match page.piece(number) {
            More::Piece(piece) => {
                let length = piece.len();
                if sender.send(client, &mut plan.known, Part::shared(Rc::new(piece), 0, length), Then::Pause).await? {
                    return Ok(Some(true));
                }
                number += 1;
            }
            More::Later => {
                here().limit(plan.settings().times.answer);
                let (call, make) = runtime::call();
                page.on_more(number, make);
                if call.wait().await.is_err() {
                    return Ok(None);
                }
            }
            More::End => return Ok(Some(false)),
            More::Broken => return Ok(None),
        }
    }
}

/// Has the application send the rest right to the visitor, because it does not come in by way of the store.
async fn straight<'s>(
    client: &mut Client<'_>,
    plan: &mut Plan<'s>,
    app: &'s App,
    file: File,
    mut sender: Sender,
) -> io::Result<Option<Next<'s>>> {
    let is_begun = sender.head.is_none();
    sender.at = sender.at.max(sender.range.start);
    let (from, last) = (sender.at, sender.range.end - 1);
    (plan.fill, plan.old, plan.asks_page) = (None, None, true);
    plan.section = Some(Box::new(Section { from, last, of: Some(file.page), to: Some(sender) }));
    let next = forward(client, plan, app).await?;
    // What breaks off must not look complete.
    if is_begun && next.is_some() { Err(ErrorKind::UnexpectedEof.into()) } else { Ok(next) }
}
