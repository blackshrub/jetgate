//! Answers that are kept for the next ones who ask for the same.
use super::{
    Changes, Client, Plan, Read, Sender, Shape, bound, codings_for, forward, hints, is_replaced,
    parts::{self, Section},
    prepare_as, send_smaller, tell_forms, write_path,
};
use crate::{
    http::{self, Body, Head, write_field},
    known::{CONDITIONS, Known, Reading, bare, encode},
    own::Own,
    part::{Part, Shared, Text},
    reuse::Reused,
    route::Next,
    runtime::{self, here},
    smaller::{LONGEST, Smaller, Whole, form_of_page, smallest},
};
use aws_lc_rs::digest::{SHA256, digest};
use cache::{Ask, Coming, Fill, Found, Head as Lead, KINDS, Look, More, Room, Settings, Stale, Store, Stored, Told, Which};
use compress::{Coding, Codings, Then};
use config::{
    model::{App, To},
    pattern,
    value::{Text as Words, Value},
};
use std::{
    cell::{Cell, OnceCell},
    fs::File,
    future::{Future, ready},
    io::{self, ErrorKind},
    pin::pin,
    rc::Rc,
    sync::Arc,
    time::Duration,
};

/// Whoever has waited for this many others in vain asks the application itself.
const VAIN: u32 = 2;

/// A piece of a page. The page counts as used until all of it has left.
struct Piece(Arc<Stored>, usize, Own);

/// A piece of a page that is still coming in. A slow visitor can hold all of them, and they count until then.
struct Counted {
    bytes: Arc<[u8]>,
    _room: Arc<Room>,
}

impl Shared for Counted {
    fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl Shared for Piece {
    fn bytes(&self) -> &[u8] {
        &self.0.pieces()[self.1]
    }

    fn file(&self) -> Option<Arc<File>> {
        self.2.file(self.bytes())
    }
}

type Bytes = Rc<dyn Shared>;
type Pieces = Rc<[Bytes]>;

pub fn pieces_of(page: &Arc<Stored>) -> Pieces {
    (0..page.pieces().len()).map(|number| Rc::new(Piece(page.clone(), number, Own::default())) as Bytes).collect()
}

/// The start of the response for one configuration block.
type SavedHead = OnceCell<(usize, Box<[u8]>)>;

/// What this worker has made of a page, for the next one who asks for it.
#[derive(Default)]
pub struct Made {
    head: SavedHead,
    /// Whether it can get smaller in that block.
    fits: OnceCell<(usize, bool)>,
    pieces: OnceCell<Pieces>,
    /// Only a worker asked for a compressed answer needs the other head and the two versions of each coding.
    compressed: OnceCell<Box<Compressed>>,
}

#[derive(Default)]
struct Compressed {
    head: SavedHead,
    forms: [[OnceCell<Bytes>; 2]; KINDS],
    /// How often this worker has sent a smaller form.
    uses: Cell<u32>,
}

impl Made {
    fn compressed(&self) -> &Compressed {
        self.compressed.get_or_init(Box::default)
    }
}

impl Compressed {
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
    /// It is a large file, whose parts are pages of their own.
    Parts(Arc<Stored>),
    /// The store wants something to be done first. The text is the key of the page.
    Ask(Found, Text),
    Refuse(u16),
}

/// The number of the store that an answer may go into, and how it is kept there.
pub fn store_for<'s>(plan: &Plan<'s>) -> Option<&'s (usize, Arc<Settings>)> {
    let known = &plan.known;
    let is_meant = (known.gets || plan.body == Body::NONE) && plan.upgrade.is_none() && matches!(known.method(), b"GET" | b"HEAD");
    known
        .setup
        .ready(known.area)
        .cache
        .as_ref()
        .filter(|_| is_meant && !lacks_claim(known) && !is_named(known) && !bound::is_personal(known) && known.reading() != Reading::Other)
}

/// Whether the application learns who this visitor is, and the key does not say it. Others would get a page that was made for this one.
fn is_named(known: &Known) -> bool {
    let says = |value: &Value| match value {
        Value::TlsClient => known.is_certified(),
        value => {
            let mut text = Vec::new();
            known.value(value, &mut text);
            !text.is_empty()
        }
    };
    known.area.settings.cache.named.iter().any(|(value, same)| says(value) && !same.iter().any(says))
}

/// Whether the key names a claim that this visitor does not have. Everybody without it would get the page of the first of them.
fn lacks_claim(known: &Known) -> bool {
    let is_empty = |value: &Value| {
        let mut text = Vec::new();
        known.value(value, &mut text);
        text.is_empty()
    };
    let mut values = known.area.settings.cache.key.iter().flat_map(Words::values);
    values.any(|value| matches!(value, Value::Login(_) | Value::Token(_)) && is_empty(value))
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
    let host = host.unwrap_or_else(|| known.site.names.first().map_or(b"", |name| bare(name.as_bytes())));
    key.extend_from_slice(host.strip_suffix(port).unwrap_or(host));
    key[scheme.len()..].make_ascii_lowercase();
    key.extend_from_slice(known.target());
    key
}

/// This line in a key says that the page was made for a visitor without a name. Version 1.0.0 kept the pages of all visitors without it, so
/// nobody finds them any more.
pub const NAMELESS: &[u8] = b"\nnobody";

/// The key that the configuration gives to a page, up to the first of the lines that say for whom it was made. With `is_whole` the first of
/// them follows that belongs to the values themselves: it says how long each of them is, so that `/a` for `bc` is not the page `/ab` for `c`.
pub fn own_key(known: &Known, text: &Words, is_whole: bool) -> Text {
    let mut key = Text::new();
    if is_whole {
        known.fill_key(text, &mut key)
    } else {
        known.fill(text, &mut key)
    }
    key
}

/// Writes what tells apart the pages of one address: they were made for others, or the application was told something else.
fn finish_key(known: &Known, mut key: Text) -> Text {
    let cache = &known.area.settings.cache;
    if cache.named.iter().any(|(_, same)| same.is_empty()) {
        key.extend_from_slice(NAMELESS);
    }
    for (name, text) in &cache.apart {
        key.push(b'\n');
        key.extend_from_slice(name.as_bytes());
        key.extend_from_slice(b": ");
        let from = key.len();
        known.fill(text, &mut key);
        // A key may lie on the disk with its page, and a secret does not belong there. Nor does any value look like the next line.
        if key.len() > from && (is_secret(name) || key[from..].contains(&b'\n')) {
            let sum = digest(&SHA256, &key[from..]);
            key.truncate(from);
            sum.as_ref().iter().take(16).for_each(|byte| key.extend_from_slice(format!("{byte:02x}").as_bytes()));
        }
    }
    key
}

/// Whether a line with this name may tell an application something that is not for everybody's eyes.
fn is_secret(name: &str) -> bool {
    let has = |word: &str| name.as_bytes().windows(word.len()).any(|part| part.eq_ignore_ascii_case(word.as_bytes()));
    ["auth", "cookie", "token", "key", "secret", "pass"].into_iter().any(has)
}

/// What the key of a page begins with: its address, and who answers there.
fn start_of_key(known: &Known, app: &App) -> Text {
    let own = known.area.settings.cache.key.as_ref();
    let mut key = own.map_or_else(|| address(known), |text| own_key(known, text, true));
    if own.is_none() {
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
    }
    // Others who ask for the same address do not come here: they may open it, and this is the page for those who may not.
    if known.is_led {
        key.push(b'\n');
        key.extend_from_slice(known.block.as_bytes());
        encode(known.path(), &mut key);
        if let Some(query) = known.query() {
            key.push(b'?');
            key.extend_from_slice(query);
        }
    }
    key
}

/// What tells a page from all others.
pub fn key(known: &Known, app: &App) -> Text {
    finish_key(known, start_of_key(known, app))
}

/// The header lines that the application gets from a visitor, for pages that differ by one of them.
struct Lines<'k, 's>(&'k Known<'s>, OnceCell<Vec<u8>>);

impl Told for Lines<'_, '_> {
    fn has(&self, name: &[u8]) -> bool {
        self.0.replaced(false).has(name)
    }

    fn lines(&self) -> &[u8] {
        self.1.get_or_init(|| {
            let (known, mut all) = (self.0, Vec::new());
            let ready = known.setup.ready(known.area);
            let replaced = known.replaced(false);
            // Whoever has shown a password gets a page of their own, whatever the application is told about it. One that is the same for
            // everybody belongs to this server, and says nothing about the visitor.
            let is_login = |name: &[u8]| name.eq_ignore_ascii_case(b"authorization");
            let is_ours = |name: &[u8]| known.area.settings.cache.has_own_login && is_login(name);
            let sent = http::lines(known.lines()).filter(|(name, _)| is_login(name) || !replaced.has(name));
            let added = http::lines(&ready.added).filter(|(name, _)| !is_ours(name));
            sent.chain(added).for_each(|(name, value)| write_field(name, value, &mut all));
            let filled = ready.added_filled.iter().filter(|(name, _)| !is_ours(name.as_bytes()));
            filled.for_each(|(name, text)| known.header_line(name, text, &mut all));
            all
        })
    }
}

/// Looks for the answer in the store.
pub fn look<'s>(plan: &mut Plan<'s>, app: &'s App) -> Way {
    (plan.fill, plan.old, plan.asks_page, plan.section, plan.known.cache) = (None, None, false, None, "");
    let Some((number, settings)) = store_for(plan) else {
        if plan.known.reading() == Reading::Other {
            plan.known.cache = "BYPASS";
        }
        return Way::Past;
    };
    plan.known.store = *number;
    let known = &plan.known;
    let setup = known.setup;
    let holds = |texts: &[Words]| texts.iter().any(|text| known.holds(text));
    let is_skipped = holds(&known.area.settings.cache.skip);
    let is_left_out = known.reading() == Reading::Empty || holds(&setup.ready(known.area).left_out);
    if is_skipped && is_left_out {
        plan.known.cache = "BYPASS";
        return Way::Past;
    }
    setup.tidy();
    let ((store, near), key, now) = (setup.store(*number), key(known, app), here().time());
    let lines = Lines(known, OnceCell::new());
    let head = Lead { sent: known.lines(), told: Some(&lines) };
    let ask = Ask { method: if known.is_head() { "HEAD" } else { "GET" }, key: &key, head, settings };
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
    if page.is_in_parts() {
        return Way::Parts(page.clone());
    }
    let (known, age) = (&mut plan.known, page.age(here().time()));
    let is_usual = page.status() == 200 && known.page_status.is_none() && known.is_plain() && !Changes::are_wanted(known, true);
    let mut sender = if is_usual {
        let (head, length, codings) = usual(known, page, made, age);
        // Nearly every answer is one piece that goes as it is.
        if codings.is_empty()
            && length > 0
            && let Some([piece]) = made.map(|made| &**made.pieces.get_or_init(|| pieces_of(page)))
        {
            let part = Part::shared(piece.clone(), 0, length as usize);
            plan.hint = hints::of_page(known, page);
            return Way::Here(head, Body::Length(length), part);
        }
        let (head, body) = (Some(head), Body::Length(length));
        Sender { head, body, range: 0..length, at: 0, codings, kind: None, press: None, changes: None }
    } else {
        match reshaped(known, app, page.status(), page.head(), age, Some(page)) {
            Ok(sender) => sender,
            Err(status) => return Way::Refuse(status),
        }
    };
    let range = sender.range.clone();
    if range.is_empty() {
        return Way::Here(sender.head.take().unwrap_or_else(Text::new), sender.body, Part::EMPTY);
    }
    plan.hint = hints::of_page(known, page);
    if sender.changes.is_some() {
        return Way::Made(Whole::Page(page.clone(), store(known).cloned()), sender);
    }
    if !sender.codings.is_empty() {
        let Some(which) = smallest(page.forms(), sender.codings) else {
            return Way::Made(Whole::Page(page.clone(), store(known).cloned()), sender);
        };
        let form = made.map_or_else(|| form_of_page(page, which), |made| made.compressed().form(page, which));
        let (length, mut head) = (form.bytes().len(), sender.head.take().unwrap_or_else(Text::new));
        if length > 0 {
            if let Some(store) = store(known).filter(|_| !which.is_better) {
                known.setup.live.improver.look_at_page(made.map(|made| &made.compressed().uses), sender.codings, page, store, known);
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
        let end = start + piece.bytes().len() as u64;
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

/// The head of a page for somebody who wants all of it, as nearly everybody does, with its length and the forms that would be smaller.
fn usual(known: &mut Known, page: &Stored, made: Option<&Made>, age: u64) -> (Text, u64, Codings) {
    let (ready, block) = (known.setup.ready(known.area), known.area.number);
    let fits = |smaller: &Smaller| smaller.fits(200, page.head());
    let smaller = ready.smaller.as_ref().filter(|smaller| match made.map(|made| made.fits.get_or_init(|| (block, fits(smaller)))) {
        Some((whose, fits)) if *whose == block => *fits,
        _ => fits(smaller),
    });
    if ready.wants_reply {
        known.reply.lines = page.head().to_vec();
    }
    let advertise = || http::values(page.head(), b"accept-ranges").next().is_none() && !ready.dropped.has(b"accept-ranges");
    if ready.policy_reads_answer && smaller.is_some() {
        let settings = &known.area.settings;
        super::visible_lines(known, 200, http::lines(page.head()), |good, lines| {
            super::tell_charset(settings, false, lines);
            tell_forms(ready, good, false, page.head(), lines);
            if advertise() {
                lines.extend_from_slice(b"accept-ranges: bytes\r\n");
            }
            if !ready.dropped.has(b"age") {
                http::write_count(b"age", age, lines);
            }
        });
    }
    let codings = smaller.map_or(Codings::NONE, |smaller| smaller.wanted(known, 200));
    let is_smaller = !codings.is_empty();
    let start = || {
        let mut head = b"HTTP/1.1 200 OK\r\n".to_vec();
        let dropped = if is_smaller { &ready.dropped_if_smaller } else { &ready.dropped };
        for (name, value) in http::lines(page.head()).filter(|(name, value)| !dropped.takes(name, value, true)) {
            write_field(name, value, &mut head);
        }
        super::tell_charset(&known.area.settings, false, &mut head);
        if smaller.is_some() {
            tell_forms(ready, true, is_smaller, page.head(), &mut head);
        }
        if !is_smaller && advertise() {
            head.extend_from_slice(b"accept-ranges: bytes\r\n");
        }
        head
    };
    let mut head = Text::new();
    let saved = made.map(|made| if is_smaller { &made.compressed().head } else { &made.head });
    match saved.map(|saved| saved.get_or_init(|| (block, start().into_boxed_slice()))) {
        Some((whose, start)) if *whose == block => head.extend_from_slice(start),
        _ => head.extend_from_slice(&start()),
    }
    if !ready.dropped.has(b"age") {
        http::write_count(b"age", age, &mut head);
    }
    super::add_lines(known, 200, false, &mut head);
    if known.is_head()
        && let Some(quickest) = codings.quickest()
        && let Some(coding) = for_head(Some(page), codings, quickest)
    {
        write_field(b"content-encoding", coding.name().as_bytes(), &mut head);
    }
    (head, if known.is_head() { 0 } else { page.length() }, codings)
}

/// GET uses the smallest saved form the visitor accepts. Empty bytes mean the original was smaller.
pub fn for_head(page: Option<&Stored>, codings: Codings, quickest: Coding) -> Option<Coding> {
    if let Some(page) = page
        && let Some(which) = smallest(page.forms(), codings)
    {
        return (!page.forms().bytes(which).is_empty()).then_some(Coding::ALL[which.kind]);
    }
    Some(quickest)
}

/// A page for everybody else, as if the application had just sent it.
pub fn reshaped(known: &mut Known, app: &App, status: u16, lines: &[u8], age: u64, saved: Option<&Stored>) -> Result<Sender, u16> {
    if known.setup.ready(known.area).wants_reply {
        known.reply.lines = lines.to_vec();
    }
    let mut text = Text::new();
    http::write_status(status, &mut text);
    text.extend_from_slice(lines);
    text.extend_from_slice(b"\r\n");
    let mut fields = http::Fields::new();
    let Head::Ok(r) = http::response(&text, false, &mut fields) else { return Err(502) };
    if is_replaced(known, &r) {
        return Err(status);
    }
    Shape { is_page: true, is_kept: true, age: Some(age) }.apply(known, app, &r, saved)
}

/// Goes the way that was found. Returns what is to be done instead if that does not work.
pub async fn go<'s>(client: &mut Client<'_>, plan: &mut Plan<'s>, app: &'s App, way: Way) -> io::Result<Option<Next<'s>>> {
    hints::tell_whole(client, plan);
    match way {
        Way::Past => return forward(client, plan, app).await,
        Way::Here(head, body, part) => client.answer(head, body, part, true).await?,
        // Most requests need none of this, so they should not carry the memory for it.
        Way::Long(pieces, sender) => Reused::beside(|| send_all(client, &mut plan.known, pieces, sender)).await?,
        Way::Made(whole, sender) => Reused::beside(|| send_smaller(client, &mut plan.known, whole, sender)).await?,
        Way::Parts(page) => return Reused::beside(|| parts::send(client, plan, app, page)).await,
        Way::Ask(found, key) => return Reused::beside(|| ask(client, plan, app, found, key)).await,
        Way::Refuse(status) => return Ok(Some(Next::Refuse(status))),
    }
    Ok(None)
}

async fn send_all(client: &mut Client<'_>, known: &mut Known<'_>, pieces: Pieces, mut sender: Sender) -> io::Result<()> {
    for piece in &*pieces {
        let length = piece.bytes().len();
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
                renew(&plan.known, &key, Some(old.clone()), ready(Some(fill)), None);
                (old, "STALE")
            }
            Found::Renew { old, fill, .. } => {
                plan.known.cache = "EXPIRED";
                (plan.old, plan.fill, plan.asks_page) = (Some(old), Some(fill), true);
                plan.section = parts::start(&plan.known, app);
                return forward(client, plan, app).await;
            }
            Found::Fetch(fill) => {
                if plan.known.cache.is_empty() {
                    plan.known.cache = "MISS";
                }
                plan.asks_page = fill.is_likely();
                plan.section = if plan.asks_page { parts::start(&plan.known, app) } else { None };
                // An answer to HEAD has no body that could be kept.
                plan.fill = (plan.asks_page || !plan.known.is_head()).then_some(fill);
                return forward(client, plan, app).await;
            }
            Found::Behind(fill) => {
                let depot = plan.known.setup.live.depots[plan.known.store].as_ref();
                let page = match depot {
                    Some(depot) => depot.fetch(&key, plan.known.lines()).await,
                    None => None,
                };
                found = fill.arrive(page, here().time());
                continue;
            }
            Found::Wait(mut ticket) => {
                // Look for a page that just arrived, but never join a third fetch after waiting twice in vain.
                let has_news = if waited < VAIN {
                    hints::tell(client, plan);
                    here().limit(settings.cache.together.unwrap_or_default());
                    let (call, make) = runtime::call();
                    ticket.on_news(make);
                    call.wait().await.is_ok()
                } else {
                    false
                };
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
        return Ok(Some(Next::Stored(page, app, None)));
    }
}

/// Whether a visitor wants a smaller form of a page that is still coming.
fn gets_smaller(known: &Known, page: &Coming) -> bool {
    let is_personal = known.setup.ready(known.area).keeps_personal;
    let is_wanted = || codings_for(known, page.status(), page.head(), is_personal).is_some_and(|codings| !codings.is_empty());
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
    let mut sender = match reshaped(&mut plan.known, app, page.status(), page.head(), age, None) {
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

/// Whether the application has seen a header of this visitor that no page for everybody is asked for with.
fn has_words_of_its_own(known: &Known) -> bool {
    let (for_all, own) = (known.replaced(true), known.replaced(false));
    let is_own =
        |name: &[u8]| for_all.has(name) && !own.has(name) && !CONDITIONS.iter().any(|one| one.as_bytes().eq_ignore_ascii_case(name));
    http::lines(known.lines()).any(|(name, _)| is_own(name))
}

/// Asks the store about the head of an answer. Returns what is done if the visitor does not get this answer. `is_start` says that there is
/// more of the page than this answer has.
pub fn read<'s>(plan: &mut Plan<'s>, app: &'s App, r: &http::Response, bytes: &[u8], is_whole: bool, is_start: bool) -> Option<Read<'s>> {
    let (mut fill, now) = (plan.fill.take()?, here().time());
    if r.status >= 400
        && let Some(page) = fill.fall_back(Stale::Status(r.status), now)
    {
        plan.known.cache = "STALE";
        return Some(Read::Stop(Next::Stored(page, app, None), is_whole));
    }
    let start = bytes.iter().position(|&c| c == b'\n').map_or(0, |end| end + 1);
    let lines = &bytes[start..r.head_len];
    let known = &mut plan.known;
    let reads_answer = known.setup.ready(known.area).cache_reads_answer;
    let left_out = |known: &mut Known, status: u16, lines: &[u8]| {
        if reads_answer {
            super::visible_lines(known, status, http::lines(lines), |_, _| {});
        }
        let skip = known.area.settings.cache.leave_out.iter().any(|text| known.holds(text));
        if reads_answer {
            // The response can still gain fields such as a charset or Accept-Ranges before it leaves.
            known.answer_lines.clear();
        }
        skip
    };
    if r.status == 304 && plan.old.is_some() {
        known.cache = "REVALIDATED";
        let page = fill.refresh_if(lines, now, |status, renewed| !left_out(known, status, renewed))?;
        return Some(Read::Stop(Next::Stored(page, app, None), is_whole));
    }
    if bound::offer(r).is_some() {
        fill.refuse();
    } else if left_out(known, r.status, lines) {
        fill.leave_out();
    } else if !plan.asks_page && parts::may_come_in_parts(known, app, r) {
        fill.leave_to_next(&parts::but_length(lines), now);
    } else if !plan.asks_page && has_words_of_its_own(known) {
        // The application may have answered to them, and nobody else has sent them. The next one is asked for without.
        fill.leave_to_next(lines, now);
    } else {
        let is_kept = if is_start { fill.head_in_parts(&parts::but_length(lines), now) } else { fill.head(r.status, lines, now) };
        plan.fill = is_kept.then_some(fill);
        if is_kept {
            return None;
        }
    }
    // A part of an answer that is not kept can only come from the application.
    let wants_part = known.method() == b"GET" && known.header(b"range").next().is_some();
    (is_start || plan.asks_page && r.status == 200 && wants_part).then_some(Read::Again(false))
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
    if part.is_empty() { part } else { piece(fill, &part).unwrap_or(part) }
}

/// Adds a piece to the page that is kept, and returns the same piece for the visitor. None: the page is not kept any more.
pub fn piece(fill: &mut Option<Fill>, bytes: &[u8]) -> Option<Part> {
    let page = fill.as_mut()?;
    let piece = Arc::<[u8]>::from(bytes);
    if !page.piece(piece.clone(), here().time()) {
        *fill = None;
        return None;
    }
    let shared: Rc<dyn Shared> = match page.room() {
        Some(room) => Rc::new(Counted { bytes: piece, _room: room }),
        None => Rc::new(piece),
    };
    Some(Part::shared(shared, 0, bytes.len()))
}

/// Fetches a page again while visitors still get the old one, or one part of it.
pub fn renew(
    known: &Known,
    key: &[u8],
    old: Option<Arc<Stored>>,
    fill: impl Future<Output = Option<Fill>> + 'static,
    section: Option<Box<Section>>,
) {
    let (setup, visitor, head, key) = (known.setup.clone(), known.visitor.clone(), known.head.to_vec(), key.to_vec());
    here().spawn(async move {
        let Some(fill) = fill.await else { return };
        let mut plan = {
            let mut fields = http::Fields::new();
            let Some(r) = http::request_again(&head, &mut fields) else { return };
            prepare_as(&setup, &visitor, &r, true)
        };
        if let Some(refusal) = super::inspect_slowly(&mut plan).await {
            plan.next = refusal;
        }
        if let Next::Forward(app) = plan.next
            && store_for(&plan).is_some()
            && self::key(&plan.known, app)[..] == key[..]
        {
            (plan.fill, plan.old, plan.asks_page) = (Some(fill), old, true);
            plan.section = section.or_else(|| parts::start(&plan.known, app));
            // If that fails, there is still the old page, and the next visitor who asks for it tries again.
            let _ = pattern::alone(pin!(forward(&mut Client::Nobody, &mut plan, app))).await;
        }
        if plan.is_judged {
            plan.conclude().await;
        } else if let Some((_, inspection)) = plan.inspection.take() {
            setup.inspections.borrow_mut().push(inspection);
        }
    });
}
