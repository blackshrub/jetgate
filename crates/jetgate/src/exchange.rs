//! What happens to a request, whichever protocol brought it.
use crate::{
    account,
    application::{self, Busy, Connected, Contact, Group, Member, Refused, Secured, Tried, sticky},
    buffers::Kind,
    clock, errors,
    files::{self, Offer, Sent},
    http::{self, Body, Chunks, Head, Headers, write_field},
    http1,
    known::{Known, Reply, Visitor, bare, climbs, encode, is_condition, keep_in_line, port},
    later::Later,
    learned,
    limits::{self, Attempt, Claim, Counter},
    list, login, memory, net,
    numbers::{self, Counting, Reason},
    pace::Pace,
    part::{Part, Pieces, Text},
    records,
    reuse::{Empty, Reused, Seldom},
    route::{self, Next},
    rules,
    runtime::{all_heard, give_way, here, sleep},
    say::{self, Level},
    setup::Setup,
    shares::Shares,
    smaller::{Press, TextKind, Whole},
    socket::{self, Either, Patience, Socket, first_of, pump_both},
    spool::{Share, Weight},
    streams::{self, Waiting},
    tags,
    why::{self, Finding, Why},
};
use cache::{Fill, Stale, Stored};
use compress::{Codings, Packing, Then};
use config::{
    model::{App, Config, Dialect, Fits, Hosts, IN_MEMORY, Limit, NewPath, Settings, Site, Target, To},
    pattern,
    value::{self, Value},
};
use firewall::{
    body::guess::is_text,
    engine::{self, Inspection, Purpose, Verdict},
    program::{PHASES, Program, Rule},
    template::Piece,
};
use messages::Frames;
use std::{
    borrow::Cow,
    cell::{Cell, RefCell},
    future::{Future, poll_fn},
    io::{self, ErrorKind, Write},
    iter, mem,
    ops::Range,
    os::fd::AsRawFd,
    pin::pin,
    ptr,
    rc::Rc,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    task::Poll,
    time::{Duration, Instant},
};

mod ahead;
mod beside;
mod bound;
mod cached;
pub mod charset;
mod cookies;
pub mod drive;
pub mod fault;
mod grpc;
pub mod hints;
mod includes;
mod memcached;
mod parts;
pub mod purge;
mod replace;
mod script;
mod shrink;
mod upload;
mod websocket;
use ahead::{Room, Taker};
use beside::Aside;
pub use cached::Made;
use fault::Fault;
use hints::Learner;
use parts::Said;
pub use replace::Changes;
use script::Records;
pub use script::{Param, params};
use shrink::{codings_for, send_smaller, tell_forms};
use upload::{Filed, Framing, Hold, Kept, MOST_HELD, hold_body, send_body};
use websocket::Reading;

/// The head of an answer may be this long.
const ANSWER_HEAD: usize = 64 * 1024;
/// A longer body stays in the kernel, unless no more than half as much of it is missing.
const LARGE: u64 = 20 * 1024;
/// The kernel confirms so much by itself at once, because it is more than one packet.
const CONFIRMED: usize = 64 * 1024;
/// So much of an answer is gathered before it is made smaller, as long as its parts follow each other this fast. As a whole it gets
/// smaller than in parts, the visitor learns its length, and it needs no memory of its own for long.
const TOGETHER: usize = 128 * 1024;
const SOON: Duration = Duration::from_millis(2);

/// How long a connection that no longer speaks HTTP may at least be silent, as long as neither side is done.
const SILENCE: Duration = Duration::from_secs(300);
/// An application that names a file for us to send says with these headers how it is to be sent.
const WITH_A_FILE: [&[u8]; 4] = [b"content-type", b"content-disposition", b"cache-control", b"expires"];
/// The type of an answer in which one event after the other comes. How long it lasts says nothing about how fast anybody is.
const EVENTS: &[u8] = b"text/event-stream";

/// What is to be done with a request. Nothing in it points to where the request came in.
pub struct Plan<'s> {
    known: Known<'s>,
    next: Next<'s>,
    /// The request as the application gets it, up to the lines about its body.
    text: Option<Text>,
    body: Body,
    in_chunks: bool,
    /// The body, as far as it is here, and what of it did not fit into memory.
    held: Part,
    more: Pieces,
    filed: Option<Box<Filed>>,
    /// A second application wants the complete body while the first reads it as it comes.
    copying: Option<Box<beside::Pending<'s>>>,
    weight: Weight,
    /// The memory for a body that the rules read, or for the list of a drive.
    share: Share,
    /// Whether this is a call of gRPC for an application that speaks it. The rules know the kind of its messages then.
    is_call: bool,
    /// How fast the body comes.
    crawl: Crawl,
    /// Some of the body has left, so nobody else can have it.
    is_spent: bool,
    /// All of the request has left.
    is_sent: bool,
    /// The browser knows what the page will need, as far as we do.
    is_told: bool,
    /// What it will hear about a page that is here already.
    hint: Option<Vec<u8>>,
    /// What the client wants to speak instead of HTTP.
    upgrade: Option<Vec<u8>>,
    /// The number that the request has at a FastCGI application.
    number: u16,
    /// The number of the rules that watch it, and what they have seen.
    inspection: Option<(usize, Box<Inspection>)>,
    /// The rules of this block still have to judge its head, and that can take long. They take it for this.
    owes_head: Option<(&'s Settings, Purpose)>,
    /// Where the record about it goes, if they find something.
    records: records::Target,
    rare: Seldom<RareInPlan>,
    /// What they have read of the body, if it was here in pieces already.
    read_back: Option<Vec<u8>>,
    /// The rules have refused it, so nobody asks them again.
    is_judged: bool,
    /// A pattern could not read one of its values in time, and it was refused for that.
    has_given_up: bool,
    /// What has come of it, once they are done.
    verdict: Option<numbers::Verdict>,
    /// Takes the answer into the store.
    fill: Option<Fill>,
    /// The page that is renewed. The application may say that it is still right.
    old: Option<Arc<Stored>>,
    /// The application is asked for the page as others may get it too. What this visitor wants of it is up to us.
    asks_page: bool,
    /// It is asked for these bytes of it only.
    section: Option<Box<parts::Section>>,
    /// It waits so long until it is its turn.
    wait: Duration,
    judges: Judges<'s>,
    places: Vec<Place<'s>>,
    /// It is a request of a visitor, and somebody wants to know how many there are.
    counting: Option<Counting<'s>>,
}

/// What only some applications and bodies need.
struct RareInPlan {
    /// How the body that is held is packed.
    packed: Packed,
    /// What memcached was asked for.
    key: Vec<u8>,
}

impl Empty for RareInPlan {
    const EMPTY: Self = Self { packed: Packed { ways: Vec::new(), is_in_pieces: false, messages: None }, key: Vec::new() };

    fn empty<'a>() -> &'a Self {
        const { &Self::EMPTY }
    }
}

/// The blocks whose limits judge a request. Most requests only get to one.
struct Judges<'s> {
    first: &'s Settings,
    /// Those of the site around it.
    site: &'s Settings,
    /// Some limits of the last one may need to know who logs in, and nobody knows that yet.
    is_open: bool,
    rare: Seldom<MoreJudges<'s>>,
}

/// What they need if the request gets to more than one, or a limit cannot count it at once.
struct MoreJudges<'s> {
    /// The blocks that it has got to by `try`, an index page, the page for an error or the word of an application.
    later: Vec<&'s Settings>,
    /// The counters that have judged it, in a site where the visitor may get to another block once it is known who they are.
    counted: Vec<usize>,
    /// Those that count by a field of the form wait until the rules have read it.
    by_form: Vec<&'s Limit>,
}

impl Empty for MoreJudges<'_> {
    const EMPTY: Self = Self { later: Vec::new(), counted: Vec::new(), by_form: Vec::new() };

    fn empty<'a>() -> &'a Self
    where
        Self: 'a,
    {
        const { &<MoreJudges<'static> as Empty>::EMPTY }
    }
}

impl Judges<'_> {
    /// Whether a limit of the last block has had nothing to say so far. The limits of a path come on top of those of the site, so the first block
    /// has these too, or does without them. nginx goes by the first block with a limit of that kind.
    fn leave(&self, known: &Known, limit: &Limit) -> bool {
        let has = |block: &Settings| block.limits.iter().any(|other| other.counter == limit.counter);
        if known.site.asks_who {
            return !self.rare.counted.contains(&limit.counter) && (has(self.first) || !has(self.site));
        }
        let Some((_, before)) = self.rare.later.split_last() else { return true };
        let before = std::iter::once(self.first).chain(before.iter().copied());
        if known.area.settings.like_nginx {
            let is_about = |limit: &Limit| known.setup.live.counters[limit.counter].counts_connections();
            return !before.flat_map(|block| &block.limits).any(|other| is_about(other) == is_about(limit));
        }
        !before.chain([self.site]).any(has)
    }
}

/// Counts a connection for as long as its request is answered.
struct Place<'s>(&'s Counter, u64);

impl Drop for Place<'_> {
    fn drop(&mut self) {
        self.0.leave(self.1);
    }
}

impl<'s> Plan<'s> {
    fn new(setup: &'s Rc<Setup>, visitor: &'s Visitor, site: &'s Site, next: Next<'s>) -> Reused<Self> {
        Reused::room().fill(Self {
            known: Known::nothing(setup, visitor, site),
            next,
            text: None,
            body: Body::NONE,
            in_chunks: false,
            held: Part::EMPTY,
            more: Pieces::default(),
            filed: None,
            copying: None,
            weight: Weight::default(),
            share: Share::default(),
            is_call: false,
            is_spent: false,
            crawl: Crawl::default(),
            is_sent: false,
            is_told: false,
            hint: None,
            upgrade: None,
            number: 1,
            inspection: None,
            owes_head: None,
            records: records::Target::default(),
            rare: Seldom::EMPTY,
            read_back: None,
            is_judged: false,
            has_given_up: false,
            verdict: None,
            fill: None,
            old: None,
            asks_page: false,
            section: None,
            wait: Duration::ZERO,
            judges: Judges { first: &site.area.settings, site: &site.area.settings, is_open: false, rare: Seldom::EMPTY },
            places: Vec::new(),
            counting: None,
        })
    }

    /// For a request that cannot be read.
    pub fn refuse(setup: &'s Rc<Setup>, visitor: &'s Visitor, status: u16) -> Reused<Self> {
        let target = setup.listener(visitor).and_then(|listener| setup.hosts(listener).any());
        let site = &setup.config().sites[target.map_or(0, |target| target.site)];
        let mut plan = Self::new(setup, visitor, site, Next::Refuse(status));
        plan.counting = Counting::begin(setup, site);
        plan
    }

    /// Several requests can share one HTTP/2 or HTTP/3 connection.
    pub fn share_connection(&mut self, streams: &'s Cell<u32>) {
        if let Some(counting) = &mut self.counting {
            counting.share(streams);
        }
    }

    /// Whether others hold all places of a limit, so that nobody knows yet whether this request is over it.
    fn waits_for_others(&self) -> bool {
        self.known.attempts.iter().any(Attempt::waits)
    }

    pub fn settings(&self) -> &'s Settings {
        &self.known.area.settings
    }

    /// Whether a script needs the whole body to learn its length and how much to receive before forwarding it.
    fn hold_for(&self, app: &App) -> (bool, u64) {
        let script = app.fcgi().is_some();
        let has_length = matches!(self.body, Body::Length(_));
        let has_to_end = script && !has_length;
        let most = if has_to_end { u64::MAX } else { self.settings().held_request(script, has_length) };
        (has_to_end, most)
    }

    /// What is answered if the application fails: an old page that is good enough then, or the error.
    fn failed(&mut self, app: &'s App, status: u16) -> Next<'s> {
        let why = match status {
            502 => Stale::Failure,
            504 => Stale::Timeout,
            _ => Stale::Status(status),
        };
        let now = here().time();
        match self.fill.take().and_then(|mut fill| fill.fall_back(why, now).or_else(|| fill.fall_back(Stale::Status(status), now))) {
            Some(page) => {
                self.known.cache = "STALE";
                Next::Stored(page, app, None)
            }
            None => Next::Refuse(status),
        }
    }

    /// The answer is not for others.
    fn keep_nothing(&mut self) {
        if let Some(fill) = self.fill.take() {
            fill.refuse();
        }
    }
}

/// The site for the name that is asked for.
fn site_for(hosts: &Hosts, name: &[u8]) -> Option<Target> {
    let name = bare(name);
    let mut small = [0; 255];
    let small = small.get_mut(..name.len())?;
    small.copy_from_slice(name);
    small.make_ascii_lowercase();
    hosts.find(small)
}

/// Reads and judges a request head.
pub fn prepare<'s>(setup: &'s Rc<Setup>, visitor: &'s Visitor, r: &http::Request) -> Reused<Plan<'s>> {
    prepare_as(setup, visitor, r, false)
}

/// The same for a page that is only renewed. Nobody waits for it, so it counts for no limit.
fn prepare_as<'s>(setup: &'s Rc<Setup>, visitor: &'s Visitor, r: &http::Request, is_renewal: bool) -> Reused<Plan<'s>> {
    // That was about another request.
    pattern::has_given_up();
    let Some(listener) = setup.listener(visitor) else { return Plan::refuse(setup, visitor, 421) };
    let hosts = setup.hosts(listener);
    // Only an old client says no name, and no other site can be mistaken for the first one then.
    let found = if r.host().is_empty() { hosts.any() } else { site_for(hosts, r.host()) };
    let site = &setup.config().sites[found.or_else(|| hosts.any()).map_or(0, |target| target.site)];
    let mut plan = Plan::new(setup, visitor, site, Next::Drop);
    if !is_renewal {
        plan.counting = Counting::begin(setup, site);
    }
    (plan.body, plan.in_chunks) = (r.body, r.body == Body::Chunked);
    plan.upgrade = r.upgrade.map(<[u8]>::to_vec);
    let is_path = plan.known.read(r);
    // Whoever has had it renewed was let in.
    plan.known.is_beside = is_renewal;
    let (ports, port) = (&setup.live.ports, setup.live.ports.at(listener));
    // The rules of TLS that held for one site do not have to be enough for another one.
    let is_misplaced = |target: Target| {
        let Some(secure) = &visitor.secure else { return false };
        let is_reachable = || port.is_some_and(|port| port.serves_with_quic(setup.config().sites[target.site].area.number));
        !ports.fits(secure, target.site) || r.version == b"HTTP/3.0" && !is_reachable()
    };
    let https = |target: Target| match port {
        // Whoever invents a port is sent there alone.
        Some(_) if visitor.secure.is_none() => Some(visitor.reached(None).port()),
        // Until the certificate is there, the site itself answers.
        _ => (target.to_https && ports.covers(target.site, bare(r.host()))).then_some(443),
    };
    if let Some(answer) = challenge(setup, r) {
        plan.next = Next::Say(200, "application/octet-stream", answer);
        return plan;
    }
    plan.next = match found {
        None => Next::Refuse(421),
        Some(_) if !is_path => Next::Refuse(400),
        Some(target) if is_misplaced(target) => Next::Refuse(421),
        Some(target) => {
            let next = route::begin(&mut plan.known, https(target));
            (plan.judges.first, plan.judges.site) = (plan.settings(), &site.area.in_case(plan.known.site_case).settings);
            next.map(|next| before_login(&mut plan, next))
                .or_else(|| hold_back(&mut plan, r, if is_renewal { Limits::None } else { Limits::All }))
                .unwrap_or_else(|| choose(&mut plan, r))
        }
    };
    // If there is a store, it has the answer already or says what to ask for.
    if let Next::Forward(app) = plan.next
        && app.fcgi().is_none()
        && cached::store_for(&plan).is_none()
    {
        plan.text = Some(request_for(&plan.known, r, app, false));
    }
    if let Some(refusal) = give_up(&mut plan) {
        plan.next = refusal;
    }
    plan
}

/// Refuses a request if a pattern of the configuration could not read one of its values in time. Nobody knows which lines hold for it then.
fn give_up<'s>(plan: &mut Plan<'s>) -> Option<Next<'s>> {
    // The page for this error may ask the same pattern again.
    if !pattern::has_given_up() || mem::replace(&mut plan.has_given_up, true) {
        return None;
    }
    let why = "A pattern of the configuration takes too long for this request. Patterns without look-around are always fast.";
    fault::say(why.to_owned(), &plan.known);
    why::because(&mut plan.known, why::Kind::Access, None, why);
    Some(Next::Refuse(500))
}

/// What an issuer of certificates wants to read when it checks one of our names. Others may do the same behind this server. It asks over HTTP,
/// but a CDN in front may come here over HTTPS, and a redirect may lead here too.
fn challenge(setup: &Setup, r: &http::Request) -> Option<Vec<u8>> {
    let token = r.target.strip_prefix(b"/.well-known/acme-challenge/")?;
    setup.live.ports.answers.token(std::str::from_utf8(token).ok()?).map(String::into_bytes)
}

/// Refuses somebody who is over a limit.
fn turn_away<'s>(plan: &mut Plan<'s>, limit: &Limit) -> Next<'s> {
    plan.known.is_over = true;
    if plan.judges.rare.later.is_empty() {
        // Nothing has been tried yet, so it counts nowhere. Later, the answer says whether it has.
        plan.known.attempts.drain(..).for_each(|mut attempt| attempt.is_bad = false);
    }
    let counter = &plan.known.setup.config().counters[limit.counter];
    let burst = limit.burst;
    let what = match counter.rate {
        None => format!("more than {burst} connections at the same time"),
        _ if limit.statuses.is_empty() => format!("more requests than the rate and a burst of {burst} allow"),
        _ => format!("more than {burst} attempts that ended badly"),
    };
    // One without a name is called after its line, which is there already.
    let name = if counter.name.starts_with("line ") { String::new() } else { format!(" in \"{}\"", counter.name) };
    why::because(&mut plan.known, why::Kind::Limit, Some(limit.at.0), format!("There were {what}{name}."));
    Next::Refuse(plan.settings().limit_status)
}

/// Refuses a body that is larger than the configuration allows. Its length is not known if it comes in chunks.
fn too_large<'s>(plan: &mut Plan<'s>, length: Option<u64>) -> Next<'s> {
    let settings = plan.settings();
    let detail = match length {
        Some(length) => format!("The body has {length} bytes, and {} are allowed.", settings.upload),
        None => format!("The body has more than the {} bytes that are allowed.", settings.upload),
    };
    if settings.upload > 0 {
        why::because(&mut plan.known, why::Kind::Upload, settings.lines.upload, detail);
    }
    Next::Refuse(413)
}

/// Waits while others hold all places of a limit that counts only bad ends, until it is known how those have ended.
async fn queue<'s>(gone: impl Future<Output = ()>, plan: &mut Plan<'s>) -> io::Result<Option<Next<'s>>> {
    let (settings, attempts) = (plan.settings(), &mut plan.known.attempts);
    let wait = async {
        let (mut left, mut pause) = (settings.times.answer, Duration::from_millis(5));
        for attempt in attempts.iter_mut().filter(|attempt| attempt.waits()) {
            loop {
                match attempt.counter.attempt(attempt.key, attempt.limit.burst, attempt.claim, here().now()) {
                    limits::Verdict::Pass => break,
                    limits::Verdict::Wait(_) if !left.is_zero() => sleep(pause).await,
                    _ => return Err(attempt.limit),
                }
                (left, pause) = (left.saturating_sub(pause), (pause * 2).min(Duration::from_millis(200)));
            }
            attempt.has_place = true;
        }
        Ok(())
    };
    let end = first_of(pin!(wait), pin!(gone)).await;
    match end {
        Either::First(Ok(())) => Ok(None),
        Either::First(Err(limit)) => Ok(Some(turn_away(plan, limit))),
        Either::Second(()) => Err(ErrorKind::ConnectionAborted.into()),
    }
}

/// Which limits judge a request now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Limits {
    All,
    None,
    /// Those that need not know who logs in, before the password is checked.
    BeforeLogin,
    /// The others, once it is checked.
    OfLogin,
}

/// Whoever is over a limit has no password checked, so that nobody can guess faster than it allows.
fn before_login<'s>(plan: &mut Plan<'s>, next: Next<'s>) -> Next<'s> {
    if matches!(next, Next::Check(_)) { limit(plan, plan.settings(), Limits::BeforeLogin).unwrap_or(next) } else { next }
}

/// Says what stands against a request before its body is here.
fn hold_back<'s>(plan: &mut Plan<'s>, r: &http::Request, limits: Limits) -> Option<Next<'s>> {
    let (known, settings) = (&plan.known, plan.settings());
    if known.is_purge() {
        // No application sees it, and the rules forbid its method.
        return None;
    }
    if let Body::Length(length) = r.body
        && settings.upload > 0
        && length > settings.upload
    {
        return Some(too_large(plan, Some(length)));
    }
    limit(plan, settings, limits).or_else(|| inspect_head(plan, r))
}

/// Has the limits of another block judge a request that has got there since. The size of its body is left to the first one: a path may allow
/// more than the script that answers for it.
fn limit_later<'s>(plan: &mut Plan<'s>, next: &Next) -> Option<Next<'s>> {
    let passed = plan.known.rare.there().map(|rare| mem::take(&mut rare.passed)).unwrap_or_default();
    let passed = passed.into_iter().map(|settings| (settings, false));
    let now = (plan.settings(), matches!(next, Next::Check(_)));
    passed.chain([now]).find_map(|(settings, is_open)| limit_in(plan, settings, is_open))
}

/// Has the limits of one of these blocks judge a request. `is_open`: nobody knows yet who logs in there.
fn limit_in<'s>(plan: &mut Plan<'s>, settings: &'s Settings, is_open: bool) -> Option<Next<'s>> {
    let judges = &mut plan.judges;
    let is_new = !ptr::eq(settings, *judges.rare.later.last().unwrap_or(&judges.first));
    if settings.limits.is_empty() || !is_new && (is_open || !judges.is_open) || plan.known.is_beside || plan.known.is_purge() {
        return None;
    }
    if is_new {
        judges.rare.own().later.push(settings);
    }
    judges.is_open = is_open;
    limit(
        plan,
        settings,
        if !is_new {
            Limits::OfLogin
        } else if is_open {
            Limits::BeforeLogin
        } else {
            Limits::All
        },
    )
}

/// Refuses a request that is over a limit, or notes how long it has to wait.
fn limit<'s>(plan: &mut Plan<'s>, settings: &'s Settings, limits: Limits) -> Option<Next<'s>> {
    let setup = plan.known.setup;
    // A name whose password was wrong is known to nobody afterwards, so attempts count by the one that is tried.
    let is_tried = |limit: &Limit, text: &value::Text| !limit.statuses.is_empty() && text.values().any(|value| *value == Value::User);
    let is_meant = |limit: &Limit, text: &value::Text| match limits {
        Limits::All => true,
        Limits::None => false,
        Limits::BeforeLogin => is_tried(limit, text) || !needs_login(text, setup.config()),
        Limits::OfLogin => !is_tried(limit, text) && needs_login(text, setup.config()),
    };
    for limit in &settings.limits {
        let text = &setup.config().counters[limit.counter].key;
        if !is_meant(limit, text) || !plan.judges.leave(&plan.known, limit) {
            continue;
        }
        if text.values().any(|value| matches!(value, Value::Form(_))) {
            plan.judges.rare.own().by_form.push(limit);
            continue;
        }
        let mut key = match limits {
            Limits::BeforeLogin if is_tried(limit, text) => plan.known.as_tried(|known| known.filled(text)),
            _ => plan.known.filled(text),
        };
        if key.is_empty() && !plan.known.named_methods().is_empty() {
            // The limit may be for the method that the visitor names for the application.
            key = plan.known.with_named(|known| known.filled(text));
        }
        // Whoever has no key is not meant.
        if key.is_empty() {
            continue;
        }
        if plan.known.site.asks_who {
            plan.judges.rare.own().counted.push(limit.counter);
        }
        if let Some(refusal) = count(plan, limit, &key) {
            return Some(refusal);
        }
    }
    None
}

/// What a request holds that only reads. With a name and a password in its head it is a guess like a form, if the limit counts wrong ones.
fn password(known: &Known, limit: &Limit, counter: &Counter) -> Claim {
    let is_basic = |sent: &&[u8]| sent.trim_ascii_start().get(..5).is_some_and(|scheme| scheme.eq_ignore_ascii_case(b"basic"));
    if !limit.statuses.iter().any(|&(first, last)| (first..=last).contains(&401) || (first..=last).contains(&403)) {
        return Claim::Nothing;
    }
    // Nobody knows which one the application takes if there are several.
    let sent: Vec<&[u8]> = known.header(b"authorization").collect();
    if sent.iter().any(is_basic) { counter.password(&sent) } else { Claim::Nothing }
}

/// Counts a request for a limit by this key, and refuses it if it is over the limit.
fn count<'s>(plan: &mut Plan<'s>, limit: &'s Limit, key: &[u8]) -> Option<Next<'s>> {
    let counter: &Counter = &plan.known.setup.live.counters[limit.counter];
    if counter.counts_connections() {
        match counter.enter(key, limit.burst) {
            Some(place) => plan.places.push(Place(counter, place)),
            None => return Some(turn_away(plan, limit)),
        }
        return None;
    }
    if !limit.statuses.is_empty() {
        let (key, came, is_deed) = (counter.number(key), here().now(), !matches!(plan.known.sent(), b"GET" | b"HEAD" | b"OPTIONS"));
        let claim = if is_deed { Claim::Place } else { password(&plan.known, limit, counter) };
        let has_place = match counter.attempt(key, limit.burst, claim, came) {
            limits::Verdict::Pass => claim != Claim::Nothing,
            limits::Verdict::Wait(_) => false,
            limits::Verdict::Refuse => return Some(turn_away(plan, limit)),
        };
        plan.known.attempts.push(Attempt { counter, limit, key, came, claim, has_place, is_bad: is_deed });
        return None;
    }
    match counter.request(key, limit.burst, limit.waiting, here().now()) {
        limits::Verdict::Pass => {}
        limits::Verdict::Wait(time) => plan.wait = plan.wait.max(time),
        limits::Verdict::Refuse => return Some(turn_away(plan, limit)),
    }
    None
}

/// Goes by the limits that count by a field of the form, as soon as the rules have read it. If the field is there several times, each value
/// counts, because nobody knows which one the application takes.
fn limit_by_form<'s>(plan: &mut Plan<'s>) -> Option<Next<'s>> {
    plan.inspection.as_ref()?;
    let limits = plan.judges.rare.there().map(|rare| mem::take(&mut rare.by_form)).unwrap_or_default();
    for limit in limits {
        let text = &plan.known.setup.config().counters[limit.counter].key;
        let field = text.values().find_map(|value| if let Value::Form(name) = value { Some(&**name) } else { None }).unwrap_or_default();
        let sent = plan.inspection.iter().flat_map(|(_, t)| t.sent());
        let values =
            sent.filter(|(place, ..)| *place == engine::Place::Value).flat_map(|(_, name, value)| account::meant(name, value, field));
        let mut names: Vec<_> = values.map(account::same).filter(|name| !name.is_empty()).collect();
        // While the rules watch, a form that they cannot read goes on to the application. All of these count as one name.
        if plan.inspection.as_ref().is_some_and(|(_, t)| !t.has_read_body()) {
            names.push(vec![0]);
        }
        // Always in the same order, so that two requests with the same names do not wait for each other.
        names.sort_unstable();
        names.dedup();
        if names.len() > MOST_NAMES {
            return Some(turn_away(plan, limit));
        }
        for name in names {
            let mut key = Vec::new();
            for piece in &text.0 {
                match piece {
                    value::Piece::Fixed(text) => key.extend_from_slice(text.as_bytes()),
                    value::Piece::Value(Value::Form(_)) => key.extend_from_slice(&name),
                    value::Piece::Value(value) => plan.known.value(value, &mut key),
                }
            }
            if let Some(refusal) = count(plan, limit, &key) {
                return Some(refusal);
            }
        }
    }
    None
}

/// The same for a request whose body is here, which then waits until it is its turn.
async fn go_by_form<'s>(client: &Client<'_>, plan: &mut Plan<'s>) -> io::Result<Option<Next<'s>>> {
    if let Some(refusal) = limit_by_form(plan) {
        plan.wait = Duration::ZERO;
        return Ok(Some(refusal));
    }
    sleep(mem::take(&mut plan.wait)).await;
    if plan.waits_for_others() { queue(client.gone(), plan).await } else { Ok(None) }
}

/// Whether a value says who has logged in, or may do so.
fn needs_login(text: &value::Text, config: &Config) -> bool {
    fn is_one(value: &Value, config: &Config, depth: usize) -> bool {
        match value {
            Value::User | Value::Login(_) => true,
            Value::Map(number) => config.maps.get(*number).filter(|_| depth > 0).is_none_or(|map| {
                let texts = [&map.from, &map.other].into_iter().chain(&map.values);
                texts.flat_map(value::Text::values).any(|value| is_one(value, config, depth - 1))
            }),
            _ => false,
        }
    }
    text.values().any(|value| is_one(value, config, 4))
}

/// Has the rules judge a request, as far as it is here. What can take long is left to `inspect_slowly`.
fn inspect_head<'s>(plan: &mut Plan<'s>, r: &http::Request) -> Option<Next<'s>> {
    let settings = plan.settings();
    let (number, setup) = (settings.rules?, plan.known.setup);
    let (firewall, _) = setup.firewall(number);
    let is_trial_slow = setup.trial(number).is_some_and(|trial| is_ever_slow(setup, trial.before));
    if firewall.is_slow(1) || r.body == Body::NONE && firewall.is_slow(2) || is_trial_slow {
        plan.owes_head = Some((settings, purpose(&plan.known, || grpc::is_call(r))));
        return None;
    }
    inspect_at_once(plan, r)
}

/// Has rules that can take long judge the head of a request. Another thread does it, and the other visitors of this worker do not wait.
async fn inspect_slowly<'s>(plan: &mut Plan<'s>) -> Option<Next<'s>> {
    let (settings, purpose) = plan.owes_head.take()?;
    let number = settings.rules?;
    let (head, mut fields) = (plan.known.head.clone(), http::Fields::new());
    let Some(mut r) = http::request_again(&head, &mut fields) else { return Some(Next::Refuse(400)) };
    r.body = if plan.known.gets { Body::NONE } else { plan.body };
    let (known, is_whole) = (&plan.known, r.body == Body::NONE);
    let (shown, judge) =
        (Shown::new(known, settings, &r, purpose, settings.watch, is_counted(known, number)), known.setup.live.judge(number));
    let mut t = known.setup.inspections.borrow_mut().pop().unwrap_or_default();
    let work = move |worker: &mut engine::Worker| {
        let mut verdict = shown.to(judge.firewall(), worker, &mut t);
        if verdict == Verdict::Pass && is_whole {
            verdict = judge.firewall().request_body(worker, &mut t, b"");
        }
        (verdict, t)
    };
    let Some((verdict, t)) = elsewhere(plan.known.client.ip(), work).await else {
        plan.is_spent = true;
        return Some(Next::Refuse(503));
    };
    plan.remember(settings, (number, t), purpose);
    let verdict = second_elsewhere(plan, verdict, is_whole, |_, _, _| Verdict::Pass).await;
    plan.follow(&verdict)
}

/// The head of a request, for rules that judge it on another thread.
struct Shown {
    head: Vec<u8>,
    /// The headers with both names, if there are some with underscores.
    both: Vec<(Vec<u8>, Vec<u8>)>,
    client: std::net::SocketAddr,
    server: std::net::SocketAddr,
    watch: bool,
    purpose: Purpose,
    is_counted: bool,
}

impl Shown {
    fn new(known: &Known, settings: &Settings, r: &http::Request, purpose: Purpose, watch: bool, is_counted: bool) -> Self {
        let owned = |(name, value): &(Cow<[u8]>, &[u8])| (name.to_vec(), value.to_vec());
        let both = with_both_names(known, settings, r.headers).iter().map(owned).collect();
        Self { head: known.head.to_vec(), both, client: known.client, server: known.visitor.server, watch, purpose, is_counted }
    }

    fn to(&self, firewall: &engine::Firewall, worker: &mut engine::Worker, t: &mut Inspection) -> Verdict {
        self.ask(|request| firewall.request_head(worker, t, request))
    }

    fn ask(&self, ask: impl FnOnce(&engine::Request) -> Verdict) -> Verdict {
        let mut fields = http::Fields::new();
        let Some(r) = http::request_again(&self.head, &mut fields) else { return Verdict::Drop };
        let headers: Vec<_> = self.both.iter().map(|(name, value)| (&**name, &**value)).collect();
        ask(&engine::Request {
            method: r.method,
            target: r.target,
            protocol: r.version,
            headers: if headers.is_empty() { r.headers } else { &headers },
            client: self.client,
            server: self.server,
            watch: self.watch,
            purpose: self.purpose,
            is_counted: self.is_counted,
        })
    }
}

/// Whether any of these rules can take long.
fn is_ever_slow(setup: &Setup, number: usize) -> bool {
    (1..=PHASES).any(|phase| setup.firewall(number).0.is_slow(phase))
}

/// Like `Plan::second_opinion`, where the code can wait. If the rules before can take long, or the body is a long one, another thread asks them.
async fn second_elsewhere(
    plan: &mut Plan<'_>,
    verdict: Verdict,
    is_whole: bool,
    answer: impl FnOnce(&engine::Firewall, &mut engine::Worker, &mut Inspection) -> Verdict + Send + 'static,
) -> Verdict {
    let setup = plan.known.setup;
    let trial = plan.inspection.as_ref().filter(|_| verdict != Verdict::Pass).and_then(|(number, _)| setup.trial(*number));
    let Some(before) = trial.map(|trial| trial.before) else { return verdict };
    if !is_ever_slow(setup, before) && !(is_whole && plan.is_long()) {
        return plan.second_opinion(verdict, is_whole, |_, firewall, watch, t| answer(firewall, watch, t));
    }
    let shown = {
        let (known, mut fields) = (&plan.known, http::Fields::new());
        let Some(r) = http::request_again(&known.head, &mut fields) else { return verdict };
        Shown::new(known, &known.area.settings, &r, purpose(known, || grpc::is_call(&r)), false, true)
    };
    let (judge, packed, (body, is_read_back)) = (setup.live.judge(before), plan.rare.packed.clone(), plan.lend());
    let mut t = setup.inspections.borrow_mut().pop().unwrap_or_default();
    let work = move |worker: &mut engine::Worker| {
        let firewall = judge.firewall();
        let mut second = shown.to(firewall, worker, &mut t);
        if second == Verdict::Pass && is_whole {
            second = judge_body(firewall, worker, &mut t, &body, &packed);
        }
        if second == Verdict::Pass {
            second = answer(firewall, worker, &mut t);
        }
        (second, t, body)
    };
    let Some((second, t, body)) = elsewhere(plan.known.client.ip(), work).await else {
        // The body is gone, so nobody else can have it.
        plan.is_spent = true;
        return verdict;
    };
    plan.take_back(body, is_read_back);
    if second == Verdict::Pass && plan.ends_slowly() {
        // What comes now counts for the one that goes on.
        plan.inspection.iter_mut().for_each(|(_, first)| first.is_counted = true);
        end_slowly(plan).await;
    }
    plan.end_second(verdict, before, second, t)
}

fn inspect_at_once<'s>(plan: &mut Plan<'s>, r: &http::Request) -> Option<Next<'s>> {
    let (known, settings) = (&plan.known, plan.settings());
    let setup = known.setup;
    let number = settings.rules?;
    let (firewall, watch) = setup.firewall(number);
    let purpose = purpose(known, || grpc::is_call(r));
    let mut t = setup.inspections.borrow_mut().pop().unwrap_or_default();
    let both = with_both_names(known, settings, r.headers);
    let headers: Vec<_> = both.iter().map(|(name, value)| (&**name, *value)).collect();
    let request = engine::Request {
        method: r.method,
        target: r.target,
        protocol: r.version,
        headers: if both.is_empty() { r.headers } else { &headers },
        client: known.client,
        server: known.visitor.server,
        watch: settings.watch,
        purpose,
        is_counted: is_counted(known, number),
    };
    let is_whole = r.body == Body::NONE;
    let mut verdict = firewall.request_head(&mut watch.borrow_mut(), &mut t, &request);
    if verdict == Verdict::Pass && is_whole {
        verdict = firewall.request_body(&mut watch.borrow_mut(), &mut t, b"");
    }
    go_by_head(plan, settings, (number, t), purpose, verdict, is_whole)
}

/// Keeps what the rules have seen in a head, and does what they say.
fn go_by_head<'s>(
    plan: &mut Plan<'s>,
    settings: &Settings,
    (number, t): (usize, Box<Inspection>),
    purpose: Purpose,
    verdict: Verdict,
    is_whole: bool,
) -> Option<Next<'s>> {
    plan.remember(settings, (number, t), purpose);
    let verdict = plan.second_opinion(verdict, is_whole, |_, _, _, _| Verdict::Pass);
    plan.follow(&verdict)
}

/// Whether these rules have counted the request before. For a part of a page they look at it once more, to read what the part shows.
fn is_counted(known: &Known, number: usize) -> bool {
    known.rare.within.is_some() && known.read_by.is_some_and(|(before, ..)| before == number)
}

/// If names with underscores pass, an application may take them for those with hyphens. So the rules read them in both ways. Nothing: there
/// are none.
fn with_both_names<'a>(known: &Known, settings: &Settings, headers: &'a [(&'a [u8], &'a [u8])]) -> Vec<(Cow<'a, [u8]>, &'a [u8])> {
    if !settings.underscores || !headers.iter().any(|(name, _)| name.contains(&b'_')) {
        return Vec::new();
    }
    let replaced = known.replaced(false);
    let others = headers.iter().filter_map(|&(name, value)| Some((Cow::Owned(http::with_hyphens(name, replaced)?), value)));
    headers.iter().map(|&(name, value)| (Cow::Borrowed(name), value)).chain(others).collect()
}

/// What the rules of this block take a request for. They know the kind of the messages of gRPC if an application speaks it.
fn purpose(known: &Known, is_call: impl FnOnce() -> bool) -> Purpose {
    match &known.area.answer {
        _ if drive::is_here(known) => Purpose::Files,
        config::model::Answer::App(app) if app.is_grpc() && is_call() => Purpose::Call,
        _ => Purpose::Page,
    }
}

impl<'s> Plan<'s> {
    /// Keeps what the rules have seen in a head.
    fn remember(&mut self, settings: &Settings, (number, t): (usize, Box<Inspection>), purpose: Purpose) {
        (self.inspection, self.records) = (Some((number, t)), self.known.setup.records(number, settings));
        self.is_call = purpose == Purpose::Call;
        self.known.read_by = Some((number, purpose, settings.watch));
    }

    /// Gives away what the rules read of the body, for another thread. And says whether it has been read back.
    fn lend(&mut self) -> (Vec<u8>, bool) {
        let read_back = self.read_back.take();
        let is_read_back = read_back.is_some();
        (read_back.unwrap_or_else(|| mem::replace(&mut self.held, Part::EMPTY).into_bytes()), is_read_back)
    }

    fn take_back(&mut self, body: Vec<u8>, is_read_back: bool) {
        if is_read_back {
            self.read_back = Some(body);
        } else {
            self.held = Text::from(body).into();
        }
    }

    /// Asks the rules before, if new ones on trial refuse something. They see all of it from the start: the request, with its body if
    /// it is whole, and what `answer` shows them. What they let pass, passes, and they judge the rest of it as well.
    fn second_opinion(
        &mut self,
        verdict: Verdict,
        is_whole: bool,
        answer: impl FnOnce(&Known, &engine::Firewall, &mut engine::Worker, &mut Inspection) -> Verdict,
    ) -> Verdict {
        let Some((before, mut second, mut t)) = self.begin_second(&verdict) else { return verdict };
        let (firewall, watch) = self.known.setup.firewall(before);
        let mut watch = watch.borrow_mut();
        if second == Verdict::Pass && is_whole {
            second = judge_body(firewall, &mut watch, &mut t, self.seen(), &self.rare.packed);
        }
        if second == Verdict::Pass {
            second = answer(&self.known, firewall, &mut watch, &mut t);
        }
        drop(watch);
        self.end_second(verdict, before, second, t)
    }

    /// What the rules read of the body.
    fn seen(&self) -> &[u8] {
        self.read_back.as_deref().unwrap_or(&self.held)
    }

    /// Whether it takes long to read the body, or to unpack it.
    fn is_long(&self) -> bool {
        self.seen().len() > AT_ONCE || self.rare.packed.is_packed()
    }

    /// Shows the head of the request to the rules before, if there are some and the new ones refuse it.
    fn begin_second(&mut self, verdict: &Verdict) -> Option<(usize, Verdict, Box<Inspection>)> {
        let (known, setup) = (&self.known, self.known.setup);
        let (number, _) = self.inspection.as_ref().filter(|_| *verdict != Verdict::Pass)?;
        let before = setup.trial(*number)?.before;
        let mut fields = http::Fields::aside();
        let r = http::request_again(&known.head, &mut fields)?;
        let both = with_both_names(known, &known.area.settings, r.headers);
        let headers: Vec<_> = both.iter().map(|(name, value)| (&**name, *value)).collect();
        let request = engine::Request {
            method: r.method,
            target: r.target,
            protocol: r.version,
            headers: if both.is_empty() { r.headers } else { &headers },
            client: known.client,
            server: known.visitor.server,
            watch: false,
            purpose: purpose(known, || grpc::is_call(&r)),
            is_counted: true,
        };
        let (firewall, watch) = setup.firewall(before);
        let mut t = setup.inspections.borrow_mut().pop().unwrap_or_default();
        let second = firewall.request_head(&mut watch.borrow_mut(), &mut t, &request);
        Some((before, second, t))
    }

    /// What counts in the end, once the rules `before` have said `second`.
    fn end_second(&mut self, verdict: Verdict, before: usize, second: Verdict, mut t: Box<Inspection>) -> Verdict {
        let (known, setup) = (&self.known, self.known.setup);
        let passes = second == Verdict::Pass;
        if passes && self.inspection.is_none() {
            // The new ones had no time to end their work. Those before go on all the same.
            t.is_counted = false;
            self.inspection = Some((before, t));
            return second;
        }
        if let Some((number, first)) = self.inspection.as_mut().filter(|_| passes) {
            mem::swap(first, &mut t);
            // What comes now counts for the one that goes on.
            (first.is_counted, t.is_counted) = (false, true);
            let trial = setup.trial(*number);
            conclude(setup, *number, &mut t, known, false, trial.map_or("", |trial| &trial.note));
            trial.into_iter().for_each(|trial| rules::disagree(trial.set));
            *number = before;
        }
        setup.inspections.borrow_mut().push(t);
        if passes { second } else { verdict }
    }

    /// Whether the rules of the block that it has got to still have to judge it. A block with others may have led it there, or one with none.
    fn is_unread(&self, next: &Next) -> bool {
        let (known, settings) = (&self.known, self.settings());
        let Some(rules) = settings.rules else { return false };
        // A part of a page shows what its own application says. The rules have read the request of the visitor, and not that.
        let is_open = known.rare.within.is_some() && self.inspection.is_none() && known.setup.ready(known.area).reads_answers;
        // What passes as a page passes as anything else. Those that only watch have let everything pass.
        let is_read = !is_open
            && known.read_by.is_some_and(|(number, purpose, watch)| {
                let is_alike = || purpose == Purpose::Page || purpose == self::purpose(known, || purpose == Purpose::Call);
                number == rules && is_alike() && (!watch || settings.watch)
            });
        // Whoever is refused by a limit gets a text or a file for it without costing any more.
        let is_for_them = match next {
            Next::Forward(_) | Next::Drive(..) | Next::Ask(_) => true,
            Next::File(_) | Next::List(..) => !known.is_page,
            _ => false,
        };
        !is_read && is_for_them && !known.is_purge()
    }

    /// Whether nobody else may have it any more: the rules have refused it, or some of its body is gone.
    fn is_withheld(&self, next: &Next) -> bool {
        match next {
            Next::Forward(_) | Next::Drive(..) => self.known.is_refused || self.is_spent && !self.known.gets,
            Next::Ask(_) => self.known.is_refused,
            _ => false,
        }
    }

    /// Has the rules end their work, and writes down what they have found.
    async fn conclude(&mut self) -> Option<numbers::Verdict> {
        if self.ends_slowly() {
            Reused::beside(|| end_slowly(self)).await;
        }
        if let Some((number, mut t)) = self.inspection.take() {
            let setup = self.known.setup;
            let verdict = conclude(setup, number, &mut t, &self.known, self.is_judged, "");
            // Those of another block may have found something before.
            self.verdict = self.verdict.max(Some(verdict));
            records::write(setup, &setup.firewall(number).0.program, &t, &self.known, self.records);
            setup.inspections.borrow_mut().push(t);
        }
        self.verdict
    }

    /// Whether the rules can take long after the answer.
    fn ends_slowly(&self) -> bool {
        self.inspection.as_ref().is_some_and(|(number, _)| self.known.setup.firewall(*number).0.is_slow(5))
    }

    /// Whether the rules want the body of the answer.
    fn wants_answer(&self) -> bool {
        self.inspection.as_ref().is_some_and(|(_, t)| t.wants_response_body())
    }

    /// Whether new rules on trial judge this request.
    fn is_on_trial(&self) -> bool {
        self.inspection.as_ref().is_some_and(|(number, _)| self.known.setup.trial(*number).is_some())
    }

    fn follow(&mut self, verdict: &Verdict) -> Option<Next<'s>> {
        self.is_judged = *verdict != Verdict::Pass;
        if self.is_judged {
            self.known.is_refused = true;
            let why = self.inspection.as_ref().map(|(number, t)| found(&self.known.setup.firewall(*number).0.program, t));
            if let Some(mut why) = why {
                why.line = self.settings().lines.rules.and_then(|at| self.known.setup.live.quotes.of(at));
                why::refused(&mut self.known, why);
            }
        }
        match verdict {
            Verdict::Pass => None,
            Verdict::Deny(status) => Some(Next::Refuse(*status)),
            Verdict::Redirect(status, to) => {
                // They see no page of this server, so there is no place for the number.
                why::note(&mut self.known, *status);
                Some(Next::Move(*status, to.to_vec()))
            }
            Verdict::Drop => Some(Next::Drop),
        }
    }
}

/// Why the firewall refuses a request: its rules that found something, and in which part of the request.
fn found(program: &Program, t: &Inspection) -> Why {
    let message = |rule: &Rule| {
        let pieces = rule.message.0.iter().map(|piece| match piece {
            Piece::Text(text) => String::from_utf8_lossy(text),
            // It may stand for something that the visitor has sent.
            _ => "...".into(),
        });
        pieces.collect::<String>()
    };
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    let one = |e: &engine::Event| {
        let rule = &program.rules[e.rule];
        Finding { rule: rule.id, message: message(rule), parts: t.fields(e).map(text).collect(), piece: text(t.piece(e)) }
    };
    let rules: Vec<_> = t.events().iter().map(one).collect();
    let detail = match t.refused() {
        Some(reason) => format!("The firewall says: {reason}."),
        None if rules.is_empty() => "The rule that has refused it writes nothing into the log.".to_owned(),
        None => String::new(),
    };
    let mut why = Why::new(why::Kind::Firewall, detail);
    why.rules = rules;
    why
}

/// Writes into the log what the firewall has found. Whoever bans clients by these lines has to know which of them stand for something that
/// was turned away.
fn say_found(known: &Known, is_refused: bool, what: &[u8]) {
    let word = if is_refused { "refused" } else { "noticed" };
    let mut line = format!("firewall: client {} {word} at", known.client.ip()).into_bytes();
    known.write_place(&mut line);
    line.push(b':');
    line.extend_from_slice(what);
    let mut place = Vec::new();
    let about = [&known.about(&mut place)[..], &[("firewall", word.as_bytes())]].concat();
    say::write(Level::Warning, &String::from_utf8_lossy(&line), &about);
}

/// Says that a server in front has named a visitor and is not believed, because no line names this server. Applications then learn its
/// address in place of the visitor's. Once an hour is enough. Strangers can send this header too, so it is only about private networks.
fn tell_about_front(known: &Known) {
    static LAST: AtomicU64 = AtomicU64::new(0);
    let settings = &known.area.settings;
    if known.header(b"x-forwarded-for").next().is_none() || known.is_own || settings.trust_header.is_some() || settings.like_nginx {
        return;
    }
    let front = known.client.ip().to_canonical();
    if learned::network(front) != front {
        return;
    }
    let (now, last) = (clock::now() / 3_600_000 + 1, LAST.load(Ordering::Relaxed));
    if now != last && LAST.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
        say::warning!(
            "{front} has sent X-Forwarded-For, as a server in front of this one does. Applications get {front} as the address of the \
             visitor. If it is your own server, write into the site: trust {front} from X-Forwarded-For"
        );
    }
}

/// Writes a request as the application gets it, up to the lines about its body.
fn request_for(known: &Known, r: &http::Request, app: &App, asks_page: bool) -> Text {
    let ready = known.setup.ready(known.area);
    let replaced = known.replaced(asks_page);
    tell_about_front(known);
    let mut out = Text::new();
    out.extend_from_slice(if asks_page { b"GET" } else { known.method() });
    out.push(b' ');
    write_path(known, app, &mut out);
    out.extend_from_slice(b" HTTP/1.1\r\n");
    if ready.keeps_host && r.host().is_empty() {
        let name = known.site.names.first().map_or("", |name| name);
        write_field(b"host", bare(name.as_bytes()), &mut out);
    }
    let is_without = known.gets && r.body != Body::NONE;
    let tags = if asks_page { Vec::new() } else { tags::given(known, replaced) };
    let cookies = sticky::cookies_for(known, app, replaced);
    let is_whole = !asks_page && !Changes::can_ask_again(known, r.body) && Changes::need_all(known) && Changes::asks_for_bytes(known);
    if is_without || is_whole || !tags.is_empty() || cookies.is_some() {
        let mut without = replaced.clone();
        if is_whole {
            without.add("range");
        }
        if is_without {
            // It goes without its body, so it must not announce one.
            without.add("content-length");
        }
        tags.iter().for_each(|(name, _)| without.add(name));
        if cookies.is_some() {
            without.add("cookie");
        }
        r.write(&without, known.area.settings.underscores, &mut out);
        cookies.iter().filter(|line| !line.is_empty()).for_each(|line| write_field(b"cookie", line, &mut out));
        tags.iter().for_each(|(name, list)| write_field(name.as_bytes(), list, &mut out));
    } else {
        r.write(replaced, known.area.settings.underscores, &mut out);
    }
    out.extend_from_slice(&ready.added);
    for (name, value) in &ready.added_filled {
        if !asks_page || !is_condition(name) {
            known.header_line(name, value, &mut out);
        }
    }
    out
}

/// Writes the path and the query that the application is asked for.
fn write_path(known: &Known, app: &App, out: &mut Vec<u8>) {
    let from = out.len();
    if let To::Text(text) = &app.to {
        // An address may have a path behind it, which is then the whole of it.
        let address = known.address(text);
        out.extend_from_slice(application::split(&address).map_or(b"", |(_, rest)| rest));
        if out.get(from) == Some(&b'?') {
            out.insert(from, b'/');
        }
    }
    let mut query = known.query();
    match &app.path {
        _ if out.len() > from => query = None,
        Some(NewPath::Whole(text)) => {
            out.extend_from_slice(&known.address(text));
            query = None;
        }
        Some(NewPath::Start { skip, by }) if !known.is_final => {
            let rest = known.path().get(*skip..).unwrap_or_default();
            // `/api../x` is a name of its own, and no way out of what the address names.
            let by = Some(by.trim_end_matches('/')).filter(|by| rest.starts_with(b"..") && !by.is_empty()).unwrap_or(by);
            out.extend_from_slice(by.as_bytes());
            encode(rest, out);
        }
        _ if known.is_rewritten => encode(known.path(), out),
        _ => return out.extend_from_slice(known.target()),
    }
    if let Some(query) = query {
        out.push(b'?');
        out.extend_from_slice(query);
    }
    keep_in_line(out, from);
}

/// Whoever asked, in any protocol.
pub enum Client<'a> {
    One(&'a mut http1::Client),
    /// One of many requests at once.
    Many(&'a streams::Client),
    /// The answer is only for the store.
    Nobody,
    /// Nobody knows yet who gets it.
    Aside(&'a mut Aside),
}

impl<'a> Client<'a> {
    async fn body(&mut self) -> io::Result<Part> {
        match self {
            Self::One(client) => client.body().await,
            Self::Many(client) => client.body().await,
            Self::Nobody | Self::Aside(_) => Ok(Part::EMPTY),
        }
    }

    async fn answer(&mut self, head: Text, body: Body, first: Part, last: bool) -> io::Result<()> {
        match self {
            Self::One(client) => client.answer(head, body, first, last).await,
            Self::Many(client) => client.answer(head, first, last).await,
            Self::Nobody => Ok(()),
            Self::Aside(aside) => aside.answer(head, &first),
        }
    }

    async fn send(&mut self, part: Part, last: bool) -> io::Result<()> {
        match self {
            Self::One(client) => client.send(part, last).await,
            Self::Many(client) => client.send(part, last).await,
            Self::Nobody => Ok(()),
            Self::Aside(aside) => aside.send(&part),
        }
    }

    /// The place of what is gathered for one of many answers. An answer that has a connection for itself needs none.
    fn place(&self) -> Option<Waiting<'a>> {
        if let &Self::Many(client) = self { Some(client.place()) } else { None }
    }

    /// The answer gets so many bytes in a second, and the first ones as fast as they can leave. Zero: no limit.
    fn pace(&mut self, speed: u64, after: u64) {
        match self {
            Self::One(client) => client.pace = Pace::new(speed, after),
            Self::Many(client) => client.pace.set(Pace::new(speed, after)),
            Self::Nobody | Self::Aside(_) => {}
        }
    }

    fn is_paced(&self) -> bool {
        match self {
            Self::One(client) => client.pace.is_some(),
            Self::Many(client) => {
                let pace = client.pace.take();
                let limited = pace.is_some();
                client.pace.set(pace);
                limited
            }
            Self::Nobody | Self::Aside(_) => false,
        }
    }

    /// Waits until all of the answer has left.
    async fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::One(client) => client.socket.flush().await,
            Self::Many(_) => {
                // The connection sends when it has its turn.
                give_way().await;
                Ok(())
            }
            Self::Nobody | Self::Aside(_) => Ok(()),
        }
    }

    async fn finish(&mut self) -> io::Result<()> {
        match self {
            Self::One(client) => client.finish().await,
            Self::Many(_) | Self::Nobody | Self::Aside(_) => Ok(()),
        }
    }

    /// How many bytes have been sent, and how many of them were the head of the answer.
    fn sent(&self) -> (u64, u64) {
        match self {
            Self::One(client) => client.sent,
            Self::Many(client) => client.sent.get(),
            Self::Nobody | Self::Aside(_) => (0, 0),
        }
    }

    /// Has the application finish its answer, or lets it stop when nobody waits any more.
    fn hold(&mut self, is_held: bool) {
        match self {
            Self::One(client) => client.is_held = is_held,
            Self::Many(client) => client.stream().hold(is_held && client.may_stay.get()),
            Self::Nobody | Self::Aside(_) => {}
        }
    }

    /// Whether the visitor sends nothing more and may have left. Otherwise the current task is called when that may have changed.
    fn is_silent(&self) -> bool {
        // In the other protocols the task ends by itself then.
        if let Self::One(client) = self { !client.is_held && client.socket.has_ended() } else { false }
    }

    /// Ends when nobody waits for the answer any more, if the protocol has a word for it.
    fn gone(&self) -> impl Future<Output = ()> + use<> {
        let stream = if let Self::Many(client) = self { Some(client.stream()) } else { None };
        poll_fn(move |_| if stream.as_ref().is_some_and(|stream| stream.is_over()) { Poll::Ready(()) } else { Poll::Pending })
    }
}

/// Whoever sends more names of accounts in one form than this is over every limit that counts by them.
const MOST_NAMES: usize = 8;
/// Whoever has closed its side of a connection gets what the application says within this time.
const LAST_WORDS: Duration = Duration::from_secs(1);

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

/// What comes next of the head of an answer. Fails if nobody waits for it any more.
async fn from_app(client: &mut Client<'_>, link: &Socket) -> io::Result<io::Result<Part>> {
    let came = poll_fn(|_| match link.poll_receive() {
        Poll::Pending if client.is_silent() => Poll::Ready(None),
        came => came.map(Some),
    });
    if let Some(came) = came.await {
        return Ok(came);
    }
    let Client::One(client) = client else { return Ok(link.receive().await) };
    match first_of(pin!(link.receive()), pin!(client.has_left())).await {
        Either::First(came) => Ok(came),
        Either::Second(()) => Err(ErrorKind::ConnectionAborted.into()),
    }
}

/// The first of it, once the application has the whole request.
async fn first_words(client: &mut Client<'_>, link: &Socket, time: Duration) -> io::Result<Result<Part, Fault>> {
    here().limit(time);
    Ok(from_app(client, link).await?.map_err(|e| Fault::silent(&e, time)))
}

/// Has the password checked, once the limits allow another try. Whoever is known may get to a block with another login.
async fn log_in(client: &Client<'_>, plan: &mut Plan<'_>) -> io::Result<()> {
    while let Next::Check(login) = plan.next {
        sleep(mem::take(&mut plan.wait)).await;
        if plan.waits_for_others()
            && let Some(refusal) = queue(client.gone(), plan).await?
        {
            plan.next = refusal;
            break;
        }
        login::check(&mut plan.known, login).await;
        if matches!(plan.known.login, Some((_, Ok(_)))) {
            plan.known.attempts.iter_mut().for_each(Attempt::is_let_in);
        }
        plan.next = after_login(plan);
    }
    Ok(())
}

/// Resume the first pass after a password check. Limits can use the authenticated name.
fn after_login<'s>(plan: &mut Plan<'s>) -> Next<'s> {
    pattern::has_given_up();
    let denied = route::allowed(&mut plan.known);
    let head = plan.known.head.clone();
    let mut fields = http::Fields::new();
    let Some(mut r) = http::request_again(&head, &mut fields) else { return Next::Refuse(400) };
    // A stream can have a body without a Content-Length header.
    r.body = plan.body;
    plan.judges.is_open = false;
    if let Some(next @ Next::Check(_)) = denied {
        return limit_later(plan, &next).unwrap_or(next);
    }
    let next = hold_back(plan, &r, Limits::OfLogin).or(denied).unwrap_or_else(|| choose(plan, &r));
    give_up(plan).unwrap_or(next)
}

/// Goes by the limits of the block that a request has got to on its way to an answer.
async fn wait_in_line<'s>(client: &Client<'_>, plan: &mut Plan<'s>, next: Next<'s>) -> io::Result<Next<'s>> {
    let Some(refusal) = limit_later(plan, &next) else {
        sleep(mem::take(&mut plan.wait)).await;
        // One that is refused already guesses nothing.
        let has_to_wait = !plan.is_judged && plan.waits_for_others();
        let refusal = if has_to_wait { queue(client.gone(), plan).await? } else { None };
        return Ok(refusal.unwrap_or(next));
    };
    plan.wait = Duration::ZERO;
    Ok(refusal)
}

/// Finds the answer. If the way there leads from a block without rules to one that has some, they judge the request now. For all that comes
/// later there is `judge_here`.
fn choose<'s>(plan: &mut Plan<'s>, r: &http::Request) -> Next<'s> {
    let next = route::answer(&mut plan.known);
    if let Some(refusal) = limit_later(plan, &next) {
        return refusal;
    }
    if plan.inspection.is_some() || plan.owes_head.is_some() || plan.known.is_purge() {
        next
    } else {
        inspect_head(plan, r).unwrap_or(next)
    }
}

/// Has the rules of the block that a request has got to judge it. It came there from a block with others or with none: by `try`, after a
/// question, by the word of an application, or as the page for an error.
async fn judge_here<'s>(client: &mut Client<'_>, plan: &mut Plan<'s>, next: Next<'s>) -> io::Result<Next<'s>> {
    // Those that have read it before are done.
    plan.conclude().await;
    let head = plan.known.head.clone();
    let mut fields = http::Fields::new();
    let Some(mut r) = http::request_again(&head, &mut fields) else { return Ok(Next::Refuse(400)) };
    r.body = if plan.known.gets { Body::NONE } else { plan.body };
    plan.read_back = None;
    if let Some(refusal) = inspect_head(plan, &r) {
        return Ok(refusal);
    }
    if let Some(refusal) = inspect_slowly(plan).await {
        return Ok(refusal);
    }
    plan.next = next;
    if r.body != Body::NONE {
        inspect_body(client, plan).await?;
    }
    Ok(mem::replace(&mut plan.next, Next::Drop))
}

/// What a request would come to that is only tried. Nothing is answered, and nobody else is asked.
pub fn tried<'s>(setup: &'s Rc<Setup>, visitor: &'s Visitor, r: &http::Request) -> Reused<Plan<'s>> {
    let mut plan = prepare(setup, visitor, r);
    while let Next::Check(login) = plan.next {
        login::check_here(&mut plan.known, login);
        plan.next = after_login(&mut plan);
    }
    if plan.owes_head.take().is_some()
        && let Some(refusal) = inspect_at_once(&mut plan, r)
    {
        plan.next = refusal;
    }
    plan
}

impl<'s> Plan<'s> {
    pub fn outcome(&self) -> (&Known<'s>, &Next<'s>) {
        (&self.known, &self.next)
    }

    /// Why it is refused.
    pub fn reason(&mut self) -> Option<Box<why::Why>> {
        self.known.why.take()
    }

    pub fn may_be_stored(&self) -> bool {
        cached::store_for(self).is_some()
    }

    /// The limits that have counted a request that is only tried, or will do so if it ends badly. Nobody else is in their counters.
    pub fn counted_by(&self) -> impl Iterator<Item = &'s Limit> {
        let (judges, mut seen) = (std::iter::once(self.judges.first).chain(self.judges.rare.later.iter().copied()), Vec::new());
        judges.flat_map(|block| &block.limits).filter(move |limit| {
            let is_new = !seen.contains(&limit.counter);
            seen.push(limit.counter);
            let is_waiting = || {
                self.judges.rare.by_form.iter().any(|other| other.counter == limit.counter)
                    || self.known.attempts.iter().any(|attempt| attempt.limit.counter == limit.counter)
            };
            is_new && (is_waiting() || self.known.setup.live.counters[limit.counter].has_counted())
        })
    }
}

/// Answers a request. After an error the connection, or what belongs to this request in it, has to end.
pub async fn run<'s>(setup: &'s Rc<Setup>, client: &mut Client<'_>, mut plan: Reused<Plan<'s>>) -> io::Result<()> {
    let mut result = Ok(());
    if matches!(plan.next, Next::Check(_)) {
        result = Reused::beside(|| log_in(client, &mut plan)).await;
    }
    if !plan.wait.is_zero() {
        sleep(mem::take(&mut plan.wait)).await;
    }
    if result.is_ok()
        && plan.owes_head.is_some()
        && let Some(refusal) = Reused::beside(|| inspect_slowly(&mut plan)).await
    {
        plan.next = refusal;
    }
    if result.is_ok() && !plan.is_judged && plan.waits_for_others() {
        match Reused::beside(|| queue(client.gone(), &mut plan)).await {
            Ok(Some(refusal)) => plan.next = refusal,
            Ok(None) => {}
            Err(e) => result = Err(e),
        }
    }
    if result.is_ok() && plan.body != Body::NONE && !plan.is_judged && plan.inspection.is_some() {
        // Few requests have a body, and the others should not carry the memory for it.
        result = Reused::beside(|| inspect_body(client, &mut plan)).await;
    }
    if result.is_ok() && !plan.judges.rare.by_form.is_empty() && !plan.is_judged {
        match Reused::beside(|| go_by_form(client, &mut plan)).await {
            Ok(Some(refusal)) => plan.next = refusal,
            Ok(None) => {}
            Err(e) => result = Err(e),
        }
    }
    if result.is_ok() {
        let gone = client.gone();
        result = match first_of(pin!(pattern::alone(pin!(answer(client, &mut plan)))), pin!(gone)).await {
            Either::First(result) => result,
            Either::Second(()) => Err(ErrorKind::ConnectionAborted.into()),
        };
    }
    if result.is_ok() || client.sent().0 > 0 {
        plan.known.end_attempts();
    } else {
        plan.known.attempts.clear();
    }
    let has_logs = !plan.settings().logs.is_empty();
    if result.is_ok() && (has_logs || plan.inspection.is_some() || plan.counting.is_some()) {
        // The answer leaves before anything else is done.
        result = client.flush().await;
    }
    let counting = plan.counting.take().map(|counting| (counting.time(), counting));
    let verdict = plan.conclude().await;
    if has_logs || counting.is_some() {
        note_end(client, &mut plan.known, result.is_ok());
    }
    if has_logs {
        write_down(setup, &mut plan.known);
    }
    if let Some((time, counting)) = counting {
        counting.end(&plan.known, time, verdict);
    }
    result?;
    client.finish().await
}

/// Goes from one way to answer to the next until one of them works.
async fn answer<'s>(client: &mut Client<'_>, plan: &mut Plan<'s>) -> io::Result<()> {
    let mut next = mem::replace(&mut plan.next, Next::Drop);
    loop {
        if let Some(refusal) = give_up(plan) {
            next = refusal;
        }
        if !ptr::eq(plan.settings(), plan.judges.first) || plan.judges.is_open || !plan.known.rare.passed.is_empty() {
            next = Reused::beside(|| wait_in_line(client, plan, next)).await?;
        }
        let is_open = matches!(next, Next::Ask(_) | Next::Check(_) | Next::Wait(_));
        if let Some(wish) = plan.known.purge.take_if(|_| !is_open) {
            next = purge::purge(&mut plan.known, wish, next);
            next = purge::once_noted(&plan.known, next).await;
        }
        if !plan.is_withheld(&next) && plan.is_unread(&next) {
            next = Reused::beside(|| judge_here(client, plan, next)).await?;
        }
        if !plan.judges.rare.by_form.is_empty()
            && !plan.is_judged
            && let Some(refusal) = Reused::beside(|| go_by_form(client, plan)).await?
        {
            next = refusal;
        }
        if plan.is_withheld(&next) {
            // This is the way to the page for an error, and the visitor reads about that error without it.
            next = Next::Refuse(if plan.known.is_refused { 403 } else { 502 });
        }
        let speed = match &next {
            Next::Stored(_, _, Some(speed)) => *speed,
            _ => plan.settings().speed,
        };
        client.pace(speed, plan.settings().speed_after);
        let is_grpc = matches!(next, Next::Forward(app) if app.is_grpc());
        if !plan.known.copies.is_empty() && !is_grpc {
            let copies = mem::take(&mut plan.known.copies);
            plan.known.is_copied = true;
            // What is larger is copied while the first application receives it, and only there it counts for the limit of all copies.
            let most = if let Next::Forward(app) = next { plan.hold_for(app).1.min(1 << 20) } else { MOST_HELD };
            if let Some(instead) = Reused::beside(|| beside::copy(client, plan, copies, most)).await? {
                next = instead;
            }
        }
        next = match next {
            // Its answers are never stored.
            Next::Forward(app) if is_grpc => match forward(client, plan, app).await? {
                Some(next) => next,
                None => return Ok(()),
            },
            Next::Forward(app) => {
                let way = cached::look(plan, app);
                match cached::go(client, plan, app, way).await? {
                    Some(next) => next,
                    None => return Ok(()),
                }
            }
            Next::Stored(page, app, _) => {
                let way = cached::at_hand(plan, app, &page, None);
                match cached::go(client, plan, app, way).await? {
                    Some(next) => next,
                    None => return Ok(()),
                }
            }
            Next::File(entry) => {
                let mut head = Text::new();
                match files::choose(&mut plan.known, &entry, &mut head) {
                    Ok(choice) => {
                        if choice.status == 200 {
                            plan.hint = entry.file().and_then(|file| hints::of_file(&plan.known, file));
                            hints::tell_whole(client, plan);
                        }
                        return send_file(client, &mut plan.known, head, choice).await;
                    }
                    Err(status) => Next::Refuse(status),
                }
            }
            Next::Inside(to) => {
                (plan.known.gets, plan.known.reply.status) = (true, 0);
                route::inside(&mut plan.known, &to)
            }
            Next::Say(status, kind, text) => {
                // A refusal with words of the site.
                why::note(&mut plan.known, status);
                return say(client, &mut plan.known, status, None, (kind, text)).await;
            }
            Next::Move(status, mut to) => {
                keep_in_line(&mut to, 0);
                return say(client, &mut plan.known, status, Some(&to), ("", Vec::new())).await;
            }
            Next::Secure(status, to) => return lead_to_tls(client, &mut plan.known, status, &to).await,
            Next::Purge(what) => purge::once_noted(&plan.known, purge::take_out(&plan.known, what)).await,
            Next::List(path, place) => match list::of(&plan.known, path, place).await {
                Ok(made) => return send_list(client, &mut plan.known, made).await,
                Err(status) => {
                    if status == 403 {
                        let detail =
                            "The user of jetgate may not read this folder, or a symbolic link leads there that \"links\" does not allow.";
                        why::because(&mut plan.known, why::Kind::File, None, detail);
                    }
                    Next::Refuse(status)
                }
            },
            Next::Drive(drive, method) => match Reused::beside(|| drive::answer(client, plan, drive, method)).await? {
                Some(next) => next,
                None => return Ok(()),
            },
            Next::Numbers(is_short) => match numbers::page(is_short).await {
                Some(text) => return send_numbers(client, &mut plan.known, is_short, text).await,
                None => Next::Refuse(503),
            },
            Next::Wait(rule) => Reused::beside(|| crate::signin::wait(&mut plan.known, rule)).await,
            Next::Back => Reused::beside(|| crate::signin::come_back(&mut plan.known)).await,
            Next::Out => Reused::beside(|| crate::signin::sign_out(&mut plan.known)).await,
            Next::Check(login) => {
                Reused::beside(|| login::check(&mut plan.known, login)).await;
                route::come_in(&mut plan.known)
            }
            Next::Ask(question) => match Reused::beside(|| beside::ask(client, plan, question)).await? {
                Some(next) => next,
                None => return Ok(()),
            },
            Next::Refuse(status) => {
                // A page of the site shows no number, but the people who run it can still look for the reason.
                why::note(&mut plan.known, status);
                // What was written for an application is not meant for the one that has the page.
                plan.text = None;
                match route::page(&mut plan.known, status) {
                    Some(next) => next,
                    // The page for an error has failed too, or there is none.
                    None => return refuse(client, plan).await,
                }
            }
            Next::Drop => {
                why::note(&mut plan.known, 444);
                plan.known.status = 444;
                return Err(ErrorKind::ConnectionAborted.into());
            }
        };
    }
}

/// Keeps a default field unless a header line removes it, replaces it or adds the same value.
fn write_default(known: &Known, status: u16, name: &[u8], value: &[u8], head: &mut Vec<u8>) {
    if !known.setup.ready(known.area).dropped_for_own.takes(name, value, is_good(status)) {
        write_field(name, value, head);
    }
}

/// Answers with the first error that there was. Whoever only asks beside a request needs no words.
async fn refuse(client: &mut Client<'_>, plan: &mut Plan<'_>) -> io::Result<()> {
    let known = &mut plan.known;
    let status = known.status;
    if status < 400 || known.is_beside {
        return say(client, known, status, None, ("", Vec::new())).await;
    }
    let (kind, text) = errors::text(known, status, known.why.as_ref().and_then(|why| why.number));
    let mut head = Text::new();
    http::write_start(status, text.len(), &mut head);
    write_default(known, status, b"content-type", kind.as_bytes(), &mut head);
    // Only the page for people has a language. A cache between here and the visitor has to know that.
    let vary: &[u8] = if kind.starts_with("text/html") { b"accept, accept-language" } else { b"accept" };
    write_default(known, status, b"vary", vary, &mut head);
    send_text(client, known, status, head, text.into()).await
}

/// Answers with a text, or with nothing but a head.
async fn say(client: &mut Client<'_>, known: &mut Known<'_>, status: u16, to: Option<&[u8]>, text: (&str, Vec<u8>)) -> io::Result<()> {
    let (kind, mut text) = text;
    let settings = &known.area.settings;
    if matches!(status, 204 | 205 | 304) {
        text.clear();
    } else if !settings.replace.is_empty()
        && let Some(mut changes) = Changes::in_type(known, route::kind_or(settings, known.path(), kind).as_bytes(), true)
    {
        text = changes.apply(Text::from(text).into(), true).to_vec();
    }
    let mut head = Text::new();
    http::write_start(status, text.len(), &mut head);
    if !text.is_empty() {
        route::write_kind(known, status, kind, &mut head);
    }
    if let Some(to) = to.filter(|to| http::is_value(to)) {
        write_field(b"location", to, &mut head);
    }
    send_text(client, known, status, head, text).await
}

/// Leads the visitor to the same address over TLS. The headers of the site are for its answers there. Over plain HTTP anybody on the way
/// can write them, and a browser has to ignore `Strict-Transport-Security` (RFC 6797, section 7.2).
async fn lead_to_tls(client: &mut Client<'_>, known: &mut Known<'_>, status: u16, to: &[u8]) -> io::Result<()> {
    known.status = status;
    let mut head = Text::new();
    http::write_start(status, 0, &mut head);
    if http::is_value(to) {
        write_field(b"location", to, &mut head);
    }
    known.setup.write_date(&mut head);
    client.answer(head, Body::Length(0), Part::EMPTY, true).await
}

/// Answers with the numbers of the server. What the configuration says about types is meant for files: a program that gets another one
/// than it knows reads nothing.
async fn send_numbers(client: &mut Client<'_>, known: &mut Known<'_>, is_short: bool, text: Arc<[u8]>) -> io::Result<()> {
    let mut head = Text::new();
    http::write_start(200, text.len(), &mut head);
    write_default(known, 200, b"content-type", if is_short { b"text/plain" } else { numbers::KIND }, &mut head);
    write_default(known, 200, b"cache-control", b"no-store", &mut head);
    add_lines(known, 200, true, &mut head);
    let length = text.len();
    // The numbers come from another thread. A scrape must not add a spare buffer to this worker's pool.
    let part = if known.is_head() { Part::EMPTY } else { Part::shared(Rc::new(text), 0, length) };
    client.answer(head, Body::Length(length as u64), part, true).await
}

/// Answers with what is in a folder.
async fn send_list(client: &mut Client<'_>, known: &mut Known<'_>, made: list::Made) -> io::Result<()> {
    let mut head = Text::new();
    http::write_start(200, made.text.len(), &mut head);
    write_default(known, 200, b"content-type", made.kind, &mut head);
    write_default(known, 200, b"vary", b"accept", &mut head);
    if made.is_cut {
        // A program cannot read the line that people see.
        write_field(b"x-incomplete", b"true", &mut head);
    }
    send_text(client, known, 200, head, made.text.into_bytes()).await
}

async fn send_text(client: &mut Client<'_>, known: &mut Known<'_>, status: u16, mut head: Text, text: Vec<u8>) -> io::Result<()> {
    add_lines(known, status, true, &mut head);
    let length = Body::Length(text.len() as u64);
    let part = if known.is_head() { Part::EMPTY } else { Text::from(text).into() };
    client.answer(head, length, part, true).await
}

async fn send_file(client: &mut Client<'_>, known: &mut Known<'_>, mut head: Text, choice: files::Choice) -> io::Result<()> {
    let files::Choice { status, what, range, changes } = choice;
    add_lines(known, status, true, &mut head);
    let length = Body::Length(range.end - range.start);
    if known.is_head() || length == Body::NONE {
        return client.answer(head, length, Part::EMPTY, true).await;
    }
    let file = match what {
        Sent::File(file) => file,
        Sent::Form(form) => return client.answer(head, length, Part::shared(form, 0, range.end as usize), true).await,
        Sent::Made(file, codings) => {
            let body = if changes.is_some() { Body::Chunked } else { length };
            let sender = Sender { head: Some(head), body, range, at: 0, codings, kind: None, press: None, changes };
            return Reused::beside(|| send_smaller(client, known, Whole::File(file), sender)).await;
        }
    };
    if let Some(part) = file.part(&range) {
        return client.answer(head, length, part, true).await;
    }
    match client {
        Client::One(client) => client.send_file(head, file.on_disk()?, range).await,
        Client::Many(client) => client.send_file(head, file.on_disk()?, range).await,
        Client::Aside(aside) if known.rare.within.is_some() => match includes::all_of(&Whole::File(file), includes::LONGEST_PART).await? {
            Some(text) => aside.answer(head, &text),
            None => Err(ErrorKind::OutOfMemory.into()),
        },
        // Nobody asks a large file whether somebody may pass.
        Client::Nobody | Client::Aside(_) => Ok(()),
    }
}

pub(crate) fn is_good(status: u16) -> bool {
    matches!(status, 200 | 201 | 204 | 206 | 301..=304 | 307 | 308)
}

/// Tells the caches on the way that what an application has answered is for one visitor. The application may not know that only some people
/// get this, or that a cache on the way does not see which method it has gone by.
fn mark_private(known: &Known, lines: &mut Vec<u8>) {
    let says = |is_it: fn(&[u8]) -> bool| http::values(lines, b"cache-control").any(is_it);
    if known.may_do_more() && !says(|how| how.eq_ignore_ascii_case(b"private")) || known.rare.signed_in.is_some() && !says(|_| true) {
        write_field(b"cache-control", b"private", lines);
    }
}

/// Whether this `Cache-Control` keeps an answer out of the caches that many visitors share, or makes them ask each time.
fn is_for_one(how: &[u8]) -> bool {
    let words = how.split(|&c| matches!(c, b',' | b'=')).map(<[u8]>::trim_ascii);
    words.into_iter().any(|word| [&b"private"[..], b"no-store", b"no-cache"].iter().any(|own| word.eq_ignore_ascii_case(own)))
}

/// Prepare the fields that a rule can read, in the order in which the visitor will see them.
fn visible_lines<'a>(
    known: &mut Known,
    status: u16,
    lines: impl Iterator<Item = http::Field<'a>>,
    generated: impl FnOnce(bool, &mut Vec<u8>),
) {
    let dropped = &known.setup.ready(known.area).dropped;
    known.status = known.page_status.unwrap_or(status);
    let good = is_good(known.status);
    let mut fields = mem::take(&mut known.answer_lines);
    fields.clear();
    for (name, value) in lines.filter(|(name, value)| !dropped.takes(name, value, good)) {
        write_field(name, value, &mut fields);
    }
    generated(good, &mut fields);
    site_lines(known, good, false, false, &mut fields);
    known.answer_lines = fields;
}

/// Include the fixed headers when a rule reads the response. Advertise HTTP/3 only when sending it.
pub(crate) fn site_lines(known: &Known, good: bool, is_own: bool, sending: bool, head: &mut Vec<u8>) {
    let setup = known.setup;
    let ready = setup.ready(known.area);
    // Another application has led here with headers of its own. They stand unless this answer or a line of the site says the same.
    if let Some(led_with) = known.rare.led_with.as_ref().filter(|_| good) {
        let dropped = if is_own { &ready.dropped_for_own } else { &ready.dropped };
        for name in WITH_A_FILE {
            let is_free = http::values(head, name).next().is_none();
            // Neither a line for all files nor the other application opens what this one has given to a single visitor.
            let is_kept = |value: &[u8]| name == b"cache-control" && is_for_one(value);
            let stays = |value: &&[u8]| is_kept(value) || is_free && !dropped.takes(name, value, true);
            http::values(led_with, name).filter(stays).for_each(|value| write_field(name, value, head));
        }
    }
    if is_own {
        head.extend_from_slice(&known.extra);
        setup.write_date(head);
    }
    if !is_own || known.rare.led_with.is_some() {
        mark_private(known, head);
    }
    head.extend_from_slice(&known.cookies);
    head.extend_from_slice(&ready.every);
    if sending && !known.is_beside {
        offer_quic(known, head);
    }
    if good {
        head.extend_from_slice(&ready.good);
        if let Some(expires) = known.area.settings.expires {
            known.setup.write_expires(expires, head);
        }
    }
}

/// Adds the lines that the configuration asks for to the head of an answer. Our own answers also say when they were made.
fn add_lines(known: &mut Known, status: u16, is_own: bool, head: &mut Vec<u8>) {
    let setup = known.setup;
    let ready = setup.ready(known.area);
    let is_good = is_good(status);
    // Use the same fields to write Cache-Control as to decide whether to compress.
    // Otherwise a new length or coding can reverse the decision on the way out.
    // A 304 describes the same representation as the corresponding 200.
    let original_status = known.status;
    // A part has its own length and Content-Range. It is never compressed here.
    let same = status != 206 && (original_status == status || original_status == 200 && status == 304);
    let mut original = (ready.policy_reads_answer && same && !known.answer_lines.is_empty()).then(|| mem::take(&mut known.answer_lines));
    known.status = status;
    // Before the answer leaves, so that the next guess finds this one counted.
    known.begin_answer();
    let keep_lines = |known: &mut Known, head: &[u8]| {
        let start = head.iter().position(|&c| c == b'\n').map_or(0, |end| end + 1);
        known.answer_lines = head[start..].to_vec();
    };
    site_lines(known, is_good, is_own, true, head);
    // A variable such as {answer.content-type} sees the fixed headers the visitor gets.
    if ready.wants_answer {
        keep_lines(known, head);
    }
    for (name, value, is_for_all) in &ready.filled {
        if is_good || *is_for_all {
            let start = head.len();
            if let Some(lines) = original.as_mut().filter(|_| name.eq_ignore_ascii_case("cache-control")) {
                mem::swap(lines, &mut known.answer_lines);
                known.status = original_status;
                known.header_line(name, value, head);
                known.status = status;
                mem::swap(lines, &mut known.answer_lines);
            } else {
                known.header_line(name, value, head);
            }
            let name = name.as_bytes();
            if ready.additions.has(name)
                && let Some(new) = http::value(&head[start..], name)
                && http::values(&head[..start], name).any(|old| old == new)
            {
                head.truncate(start);
            }
        }
    }
    if ready.wants_answer || known.is_beside {
        keep_lines(known, head);
    }
}

/// Says that the site speaks HTTP/3 too, once for each connection. Browsers remember it for a day, and come with it the next time.
///
/// Who comes with HTTP/3 hears it as well: that makes the day begin again. And whoever came because of the DNS hears it here for the
/// first time. Until then Chrome does not know that it may ask for everything at once, and holds back all scripts and pictures but six.
fn offer_quic(known: &Known, head: &mut Vec<u8>) {
    let (visitor, site) = (known.visitor, known.site.area.number);
    if visitor.told_quic.replace(site as u32) == site as u32 {
        return;
    }
    let live = &known.setup.live;
    let door = live.door(visitor).filter(|door| door.has_quic);
    let is_served = door.and_then(|door| live.ports.at(door.listener)).is_some_and(|port| port.serves_with_quic(site));
    let is_said = known.area.settings.headers.iter().any(|line| line.name.eq_ignore_ascii_case("alt-svc"));
    if is_served && !is_said {
        // The port as the visitor knows it. The one here can be another, behind a router or for a container.
        let port = known.header(b"host").next().and_then(port).unwrap_or(443);
        let _ = write!(head, "alt-svc: h3=\":{port}\"; ma=86400\r\n");
    }
}

/// Has rules that can take long judge the request as a whole, on a thread where no other visitor waits for it. If there is no time for it,
/// what was found before is written down all the same.
async fn end_slowly(plan: &mut Plan<'_>) {
    let Some((number, t)) = plan.inspection.take() else { return };
    let (judge, kept) = (plan.known.setup.live.judge(number), Arc::new(Mutex::new(Some(t))));
    let theirs = kept.clone();
    let work = move |worker: &mut engine::Worker| {
        let mut t = theirs.lock().unwrap_or_else(PoisonError::into_inner).take()?;
        judge.firewall().finish(worker, &mut t);
        Some(t)
    };
    let ended = elsewhere(plan.known.client.ip(), work).await.flatten();
    let t = ended.or_else(|| {
        let mut t = kept.lock().unwrap_or_else(PoisonError::into_inner).take()?;
        t.is_over = true;
        Some(t)
    });
    plan.inspection = t.map(|t| (number, t));
}

/// Lets the rules judge the request as a whole, and writes down what they found, with a note at the end of each line.
fn conclude(setup: &Setup, number: usize, t: &mut Inspection, known: &Known, is_judged: bool, note: &str) -> numbers::Verdict {
    let (firewall, watch) = setup.firewall(number);
    firewall.finish(&mut watch.borrow_mut(), t);
    let has_found = !t.events().is_empty() || t.refused().is_some();
    for e in t.events() {
        let mut found = Vec::new();
        t.write_event(&firewall.program, e, &mut found);
        found.extend_from_slice(note.as_bytes());
        say_found(known, is_judged, &found);
    }
    if let Some(reason) = t.refused() {
        say_found(known, is_judged, format!(" {reason}{note}").as_bytes());
    }
    if !is_judged && note.is_empty() && t.would_refuse() {
        let mut why = found(&firewall.program, t);
        why.line = known.area.settings.lines.rules.and_then(|at| setup.live.quotes.of(at));
        why::watched(known, why);
    }
    match (is_judged, has_found) {
        (true, _) => numbers::Verdict::Refused,
        (false, true) => numbers::Verdict::Noticed,
        (false, false) => numbers::Verdict::Passed,
    }
}

/// Notes what the visitor has got in the end.
fn note_end(client: &Client<'_>, known: &mut Known<'_>, is_answered: bool) {
    (known.sent, known.sent_head) = client.sent();
    if !is_answered && known.sent == 0 && known.status != 444 {
        // Whoever asked has left before there was an answer. nginx has given this a number too.
        known.status = 499;
    }
}

/// Adds the request to the logs that want to have it.
fn write_down(setup: &Rc<Setup>, known: &mut Known<'_>) {
    let area = known.area;
    for (number, condition) in &area.settings.logs {
        if condition.as_ref().is_none_or(|test| crate::route::holds(known, test)) {
            setup.log_lines.add(known, *number, &setup.live.logs[*number]);
        }
    }
    setup.tidy();
}

/// A body up to this size is held for the rules whatever others hold.
const SMALL: usize = 256 << 10;

/// So many times the text that the rules read may come out of a packed body. Pictures within JSON count here, and not there.
const PACKED: usize = 4;
/// Nobody packs a body more often than this. What is packed more often is not unpacked to its end, and counts as too long.
const LAYERS: usize = 3;
/// A body up to this size is judged at once. A longer one takes some thousandths of a second or more, and so may a packed one. The other
/// visitors of this worker do not wait for that, because another thread does it.
const AT_ONCE: usize = 64 << 10;
/// So long somebody waits for the judgement of a long body at most.
const PATIENCE: Duration = Duration::from_secs(30);

static LONG: Later = Later::wide("long bodies", 5);
/// So many are judged there or wait for it, and so many of them from one network. The others wait until one of those is done.
static PLACES: Shares = Shares::new(256, 32);

thread_local! {
    /// What a thread for long bodies remembers from one to the next.
    static REMEMBERED: RefCell<engine::Worker> = RefCell::default();
}

/// What the rules with this number say about the body that is held, or nothing if there is no time for it.
async fn judge(plan: &mut Plan<'_>, number: usize, mut t: Box<Inspection>) -> Option<(Verdict, Box<Inspection>)> {
    let setup = plan.known.setup;
    let (firewall, watch) = setup.firewall(number);
    if !(plan.is_long() && t.wants_request_body() || firewall.is_slow(2)) {
        let verdict = judge_body(firewall, &mut watch.borrow_mut(), &mut t, plan.seen(), &plan.rare.packed);
        return Some((verdict, t));
    }
    let (judge, packed, (body, is_read_back)) = (setup.live.judge(number), plan.rare.packed.clone(), plan.lend());
    let work = move |worker: &mut engine::Worker| (judge_body(judge.firewall(), worker, &mut t, &body, &packed), t, body);
    let (verdict, t, body) = elsewhere(plan.known.client.ip(), work).await?;
    plan.take_back(body, is_read_back);
    Some((verdict, t))
}

/// Has the rules do something that takes long, on a thread where no visitor waits for it. Nothing: there is no time for it.
async fn elsewhere<T: Send + 'static>(client: std::net::IpAddr, work: impl FnOnce(&mut engine::Worker) -> T + Send + 'static) -> Option<T> {
    let (mut left, mut pause) = (PATIENCE, Duration::from_millis(1));
    let place = loop {
        if let Some(place) = PLACES.take(client) {
            break place;
        }
        if left.is_zero() {
            return None;
        }
        sleep(pause).await;
        (left, pause) = (left.saturating_sub(pause), (pause * 2).min(Duration::from_millis(50)));
    };
    let work = move || {
        let result = REMEMBERED.with_borrow_mut(work);
        drop(place);
        result
    };
    LONG.run(Some(PATIENCE), work).await.ok()
}

/// Shows a body to the rules as the application will read it.
fn judge_body(firewall: &engine::Firewall, watch: &mut engine::Worker, t: &mut Inspection, body: &[u8], packed: &Packed) -> Verdict {
    if !packed.is_packed() {
        return firewall.request_body(watch, t, body);
    }
    let most = firewall.program.settings.request_limit_without_files.saturating_mul(PACKED);
    let Unpacked { layers, scraps, has_secrets } = packed.unpack(body, most);
    // Most applications never ask whether a body is packed, and some ask only once.
    let mut all: Vec<_> = iter::once(body).chain(layers.iter().map(Vec::as_slice)).collect();
    let mut text = all.pop().unwrap_or_default();
    let mut is_cut = packed.ways.len() > LAYERS;
    if text.len() > most && !layers.is_empty() {
        (text, is_cut) = (&text[..most], true);
    }
    all.extend(scraps.iter().map(Vec::as_slice));
    firewall.unpacked_body(watch, t, &engine::Unpacked { text, is_cut, has_secrets, packed: &all })
}

/// What is in a packed body.
#[derive(Default)]
struct Unpacked {
    /// What comes out of it with each layer, the text last. No layer if it is not packed, whatever it says.
    layers: Vec<Vec<u8>>,
    /// The few bytes that somebody finds who unpacks it although it is not packed.
    scraps: Vec<Vec<u8>>,
    /// Whether somebody else could find more in it.
    has_secrets: bool,
}

/// How a body is packed.
#[derive(Clone, Default)]
struct Packed {
    /// The ways, the last one first.
    ways: Vec<Packing>,
    /// Whether it comes in pieces with a line before each, as clients of S3 send it. They name that beside the ways.
    is_in_pieces: bool,
    /// The way of the messages in it that say they are packed. Connect puts several into a body, and each one says it for itself.
    messages: Option<Packing>,
}

/// The names in the lines `Content-Encoding`, in the order in which somebody has packed.
fn ways<'a>(lines: impl Iterator<Item = &'a [u8]>) -> impl Iterator<Item = &'a [u8]> {
    lines.flat_map(|line| line.split(|byte| *byte == b',')).map(<[u8]>::trim_ascii)
}

impl Packed {
    fn of(known: &Known) -> Self {
        let mut packed = Self::default();
        for name in ways(known.header(b"content-encoding")) {
            packed.ways.extend(Packing::named(name));
            packed.is_in_pieces |= name.eq_ignore_ascii_case(b"aws-chunked");
        }
        packed.ways.reverse();
        let mut kinds = known.header(b"content-type").map(<[u8]>::trim_ascii);
        if kinds.any(|kind| kind.get(..CONNECT.len()).is_some_and(|start| start.eq_ignore_ascii_case(CONNECT))) {
            packed.messages = known.header(b"connect-content-encoding").find_map(|name| Packing::named(name.trim_ascii()));
        }
        packed
    }

    fn is_packed(&self) -> bool {
        !self.ways.is_empty() || self.messages.is_some()
    }

    /// Of a longer text comes one byte more than `most`.
    fn unpack(&self, body: &[u8], most: usize) -> Unpacked {
        let mut all = Unpacked::default();
        for way in self.ways.iter().take(LAYERS) {
            let outer = all.layers.last().map_or(body, Vec::as_slice);
            let (inner, is_all) = way.unpack_all(outer, most.saturating_add(1));
            // Some say that a text is packed, and it is not. Nobody finds anything else in that.
            if !is_all && !is_text(outer) && !(self.is_in_pieces && starts_with_length(outer)) {
                match way.scraps(outer) {
                    Some(scraps) => all.scraps.extend(scraps),
                    None => all.has_secrets = true,
                }
            }
            if inner.is_empty() && !is_all {
                break;
            }
            all.layers.push(inner);
        }
        if let Some(way) = self.messages {
            let (messages, is_all) = unpack_messages(all.layers.last().map_or(body, Vec::as_slice), way, most.saturating_add(1));
            all.has_secrets |= !is_all;
            all.layers.push(messages);
        }
        all
    }
}

/// What the content type of a stream of Connect begins with.
const CONNECT: &[u8] = b"application/connect+";

/// The same messages, none of them packed, and whether nobody could find more in them. Each one has a sign and its length in front of it, and
/// the first bit of the sign says that it is packed.
fn unpack_messages(mut body: &[u8], way: Packing, most: usize) -> (Vec<u8>, bool) {
    /// Nobody sends more packed ones in one body, and each one takes time, even with nothing in it.
    const MESSAGES: usize = 10_000;
    let (mut out, mut left) = (Vec::new(), MESSAGES);
    while let [sign, a, b, c, d, rest @ ..] = body {
        let (message, next) = rest.split_at(rest.len().min(u32::from_be_bytes([*a, *b, *c, *d]) as usize));
        let (mut inner, mut is_whole) = (Vec::new(), true);
        let is_packed = sign & 1 == 1 && !message.is_empty();
        if is_packed {
            if left == 0 {
                return (out, false);
            }
            left -= 1;
            (inner, is_whole) = way.unpack_all(message, most.saturating_sub(out.len()));
        }
        let text = if is_packed { &inner } else { message };
        out.push(sign & !1);
        out.extend_from_slice(&u32::try_from(text.len()).unwrap_or(u32::MAX).to_be_bytes());
        out.extend_from_slice(text);
        if out.len() >= most || !is_whole {
            out.truncate(most);
            return (out, is_whole);
        }
        body = next;
    }
    (out, true)
}

/// Whether these bytes begin with a length, as each piece does that a client of S3 signs.
fn starts_with_length(bytes: &[u8]) -> bool {
    let digits = bytes.iter().take_while(|byte| byte.is_ascii_hexdigit()).count();
    (1..=16).contains(&digits) && matches!(bytes.get(digits), Some(b';' | b'\r'))
}

/// Holds a request until its body is here and judged, as far as the rules want to see it.
async fn inspect_body(client: &mut Client<'_>, plan: &mut Plan<'_>) -> io::Result<()> {
    let setup = plan.known.setup;
    let Some((number, t)) = &plan.inspection else { return Ok(()) };
    let (number, wants_body) = (*number, t.wants_request_body());
    let (firewall, _) = setup.firewall(number);
    // The messages of gRPC are binary and may never end. And the files that somebody puts on a drive are their own affair.
    let is_file = plan.known.method() == b"PUT" && drive::is_here(&plan.known);
    if wants_body && !plan.is_call && !is_file {
        if let Err(refusal) = take_body(client, plan, firewall.program.settings.request_limit).await? {
            // Some of it is gone, so nobody else can have it. The rules are not done with the head either, which leads on to the page for it.
            (plan.is_spent, plan.known.read_by, plan.next) = (true, None, refusal);
            return Ok(());
        }
        let packed = Packed::of(&plan.known);
        if packed.is_packed() {
            plan.rare.own().packed = packed;
        }
    }
    let Some((number, t)) = plan.inspection.take() else { return Ok(()) };
    let Some((verdict, t)) = judge(plan, number, t).await else {
        (plan.is_spent, plan.known.read_by, plan.next) = (true, None, Next::Refuse(503));
        return Ok(());
    };
    plan.inspection = Some((number, t));
    let verdict = second_elsewhere(plan, verdict, true, |_, _, _| Verdict::Pass).await;
    if let Some(next) = plan.follow(&verdict) {
        plan.next = next;
    }
    Ok(())
}

/// Takes in as much of a body as the rules want to read. Zero: all of it. Or says what stands against it.
async fn take_body<'s>(client: &mut Client<'_>, plan: &mut Plan<'s>, limit: usize) -> io::Result<Result<(), Next<'s>>> {
    let settings = plan.settings();
    let most = if limit == 0 { usize::MAX } else { limit + 1 };
    // Some of it, or all, may have been taken in for others before.
    let has_begun = plan.has_come() > 0;
    let mut whole = if has_begun { plan.start_of_body(most).await? } else { Vec::new() };
    if whole.len() > SMALL && !plan.share.grows(whole.len()) {
        return Ok(Err(Next::Refuse(503)));
    }
    let is_over = has_begun && plan.body == Body::Length(plan.has_come());
    while !is_over && whole.len() < most {
        let part = match plan.crawl.next(client, settings.times.body).await {
            Ok(part) => part,
            Err(e) => return fault_of_client(e).map(|status| Err(Next::Refuse(status))),
        };
        whole.extend_from_slice(&part);
        plan.known.body = whole.len() as u64;
        if part.is_empty() {
            plan.body = Body::Length(whole.len() as u64);
            break;
        }
        if settings.upload > 0 && plan.known.body > settings.upload {
            return Ok(Err(too_large(plan, None)));
        }
        // Small ones always have a place, so nobody can take it away from them.
        if whole.len() > SMALL && !plan.share.grows(part.len()) {
            return Ok(Err(Next::Refuse(503)));
        }
        if has_begun {
            plan.keep(part, None);
        }
    }
    if has_begun {
        plan.read_back = Some(whole);
    } else {
        plan.held = Text::from(whole).into();
    }
    Ok(Ok(()))
}

/// Notices somebody who sends or takes a byte now and then, only to keep the connection and whoever waits.
#[derive(Default)]
pub struct Crawl {
    /// How many thousandths of a second somebody has waited, and how many bytes came or were taken.
    waited: u64,
    came: u64,
}

impl Crawl {
    /// The next part of a body, which may be silent for so long. Whoever only crawls has no more time than that for all of it.
    async fn next(&mut self, client: &mut Client<'_>, time: Duration) -> io::Result<Part> {
        here().limit(time);
        let from = here().now();
        let part = client.body().await?;
        self.note(from, part.len(), time)?;
        Ok(part)
    }

    /// Something has come, or was taken, for which somebody has waited since then.
    pub fn note(&mut self, from: u64, size: usize, time: Duration) -> io::Result<()> {
        self.waited += here().now().saturating_sub(from);
        self.came += size as u64;
        let is_crawling = size > 0 && u128::from(self.waited) > time.as_millis() && self.came < memory::least(self.waited);
        if is_crawling { Err(ErrorKind::TimedOut.into()) } else { Ok(()) }
    }
}

/// The status for a body that did not come as it should, if there is still somebody to tell it.
fn fault_of_client(error: io::Error) -> io::Result<u16> {
    match error.kind() {
        ErrorKind::TimedOut => Ok(408),
        ErrorKind::InvalidData => Ok(400),
        _ => Err(error),
    }
}

/// An answer of an application, once its head is read and judged.
struct Answer {
    /// Whether it offers to sign in the connection, and nothing else.
    offer: Option<bool>,
    /// Bytes per second for a new answer. Zero removes the limit, None keeps the current allowance.
    speed: Option<u64>,
    sender: Sender,
    used: usize,
    body: Body,
    reusable: bool,
    upgrades: bool,
    /// The rules read what the visitor says from now on.
    reading: Option<Reading>,
    /// The rules want to see the body before anybody gets it.
    is_watched: bool,
    /// How its body is packed, if the rules read it and know how.
    packing: Vec<Packing>,
    /// It comes from a script.
    records: Option<Box<Records>>,
    /// So much of it does not wait for a slow visitor.
    ahead: u64,
    learner: Option<Box<Learner>>,
    /// It is only the start of a large file, which has so many bytes.
    start_of: Option<u64>,
}

impl Answer {
    /// One that nothing else is to be done with.
    fn with(sender: Sender, r: &http::Response, ahead: u64) -> Self {
        Self {
            offer: None,
            speed: None,
            sender,
            used: r.head_len,
            body: r.body,
            reusable: r.reusable,
            upgrades: false,
            reading: None,
            is_watched: false,
            packing: Vec::new(),
            records: None,
            ahead,
            learner: None,
            start_of: None,
        }
    }
}

/// How the visitor gets an answer.
struct Sender {
    /// Nothing once it has been sent.
    head: Option<Text>,
    /// How the visitor finds the end.
    body: Body,
    /// What the visitor gets of the body, and how much of it has come so far.
    range: Range<u64>,
    at: u64,
    /// The visitor likes these best. None if the body stays as it is.
    codings: Codings,
    /// What it is written in, if an application has made it for this visitor.
    kind: Option<TextKind>,
    press: Option<Box<Press>>,
    /// The texts in it that others take the place of.
    changes: Option<Box<Changes>>,
}

impl Sender {
    const NOBODY: Self =
        Self { head: None, body: Body::NONE, range: 0..0, at: 0, codings: Codings::NONE, kind: None, press: None, changes: None };

    /// Sends what belongs to the visitor in this part. Returns whether that was all.
    async fn send(&mut self, client: &mut Client<'_>, known: &mut Known<'_>, mut part: Part, then: Then) -> io::Result<bool> {
        let (start, length) = (self.at, part.len() as u64);
        self.at += length;
        if self.range.end < self.at {
            part.shorten(self.range.end.saturating_sub(start) as usize);
        }
        if self.range.start > start {
            part.skip((self.range.start - start).min(length) as usize);
        }
        let is_last = then == Then::Nothing || self.at >= self.range.end;
        let mut head = self.head.take();
        let has_reader = matches!(client, Client::One(_) | Client::Many(_));
        if let Some(changes) = self.changes.as_mut().filter(|_| matches!(client, Client::Aside(_))) {
            // A page gets what it includes in UTF-8. What else changes in it changes with the page.
            part = changes.decode(part, is_last);
        }
        if let Some(changes) = self.changes.as_mut().filter(|_| has_reader) {
            part = changes.apply(part, is_last);
            if let Some(head) = head.as_mut().filter(|_| self.codings.is_empty()) {
                // Before the end nobody knows how long it gets.
                let length = is_last.then_some(part.len() as u64);
                self.tell(known, head, None, length);
            }
        }
        if !self.codings.is_empty() && !matches!(client, Client::Nobody) {
            part = self.shrink(known, head.as_mut(), part, if is_last { Then::Nothing } else { then });
        }
        match head {
            Some(head) => client.answer(head, self.body, part, is_last).await?,
            None if part.is_empty() && !is_last => {}
            None => client.send(part, is_last).await?,
        }
        Ok(is_last)
    }
}

/// What the head of an answer says.
enum Read<'s> {
    Partial,
    /// An answer before the answer.
    Interim(usize),
    /// Another application may have a better one. Says whether this one is complete.
    Elsewhere(u16, bool),
    /// The application is asked once more: for the whole page, or what it has for this visitor.
    Again(bool),
    /// Something else is answered. Says whether this answer is complete, so that its connection can be used again.
    Stop(Next<'s>, bool),
    /// The rules judge the head of this answer on another thread before it goes on.
    Judge(Box<Unjudged>),
    Answer(Reused<Answer>),
}

/// What is known of an answer when the rules get to judge its head.
struct Told {
    /// The head that the whole page would have had, if this is only its start.
    start: Option<Text>,
    /// The number is there if more of the page is left.
    start_of: Option<u64>,
    used: usize,
    body: Body,
    reusable: bool,
    is_whole: bool,
}

/// An answer that waits for rules that can take long.
struct Unjudged {
    told: Told,
    headers: Vec<(Vec<u8>, Vec<u8>)>,
    packing: Vec<Packing>,
    status: u16,
    has_body: bool,
}

/// In a call of its own, because the list of the lines of a head is large, and nobody needs it while the answer goes on.
#[inline(never)]
fn read_answer<'s>(plan: &mut Plan<'s>, app: &'s App, bytes: &[u8], retry_since: Option<u64>) -> Read<'s> {
    let mut fields = http::Fields::new();
    let r = match http::response(bytes, plan.known.is_head() && !plan.asks_page, &mut fields) {
        Head::Ok(r) => r,
        Head::Partial if bytes.len() < ANSWER_HEAD => return Read::Partial,
        read => {
            let is_answer = bytes.starts_with(b"HTTP/1.");
            let fault = if is_answer { Fault::garbled(matches!(read, Head::Partial)) } else { Fault::strange(false) };
            fault.log(&plan.known);
            return Read::Stop(plan.failed(app, 502), false);
        }
    };
    let upgrades = r.status == 101;
    if r.status < 200 && !upgrades {
        return Read::Interim(r.head_len);
    }
    if upgrades && (plan.upgrade.is_none() || r.upgrade.is_none()) {
        Fault::new(502, "it goes on in another protocol, and nobody has asked for that", Reason::Invalid).log(&plan.known);
        return Read::Stop(plan.failed(app, 502), false);
    }
    let (setup, settings) = (plan.known.setup, plan.settings());
    plan.known.reply.status = r.status;
    let is_whole = r.reusable && r.body == Body::Length((bytes.len() - r.head_len) as u64);
    // Waiting for the head may have taken the rest of the retry window. Keep the original response then.
    if let Some(started) = retry_since
        && settings.retry.statuses.contains(&r.status)
        && in_time(started, settings.retry.time)
    {
        return Read::Elsewhere(r.status, is_whole);
    }
    let (used, body, reusable) = (r.head_len, r.body, r.reusable);
    let (start, start_of) = match parts::read(plan, app, &r, is_whole) {
        Said::Page => (None, None),
        Said::Start(head, total) => (Some(head), total),
        Said::Done(read) => return read,
    };
    let (mut fields, mut own_head): (Option<Box<http::Fields>>, _) = (None, bytes);
    let r = match &start {
        None => r,
        // From here on it is the start of the whole page.
        Some(head) => match http::response(head, false, fields.insert(http::Fields::aside())) {
            Head::Ok(r) => {
                (own_head, plan.known.reply.status) = (head, r.status);
                r
            }
            _ => return Read::Stop(plan.failed(app, 502), false),
        },
    };
    let ready = setup.ready(plan.known.area);
    if plan.counting.is_some() {
        let kind = r.header(b"content-type").unwrap_or_default();
        plan.known.is_endless = upgrades || is_events(kind);
    }
    if ready.wants_reply || plan.known.is_beside || plan.is_on_trial() {
        plan.known.reply.lines.clear();
        r.headers.iter().for_each(|(name, value)| write_field(name, value, &mut plan.known.reply.lines));
    }
    if let Some(read) = cached::read(plan, app, &r, own_head, is_whole, start_of.is_some()) {
        return read;
    }
    let can_ask_again = !plan.asks_page && Changes::can_ask_again(&plan.known, plan.body);
    if r.status == 206 && Changes::are_in_part(&plan.known, &r, can_ask_again && Changes::asks_for_bytes(&plan.known)) {
        // Nobody can say which part of a changed page this is, and it may show what the change hides. In pieces, the rules would find nothing.
        if can_ask_again {
            return Read::Again(true);
        }
        let why = "it sends a part of a page that was asked for as a whole, and the lines \"replace\", \"includes\", \"charset\" and \"rules responses\" \
                   need all of it";
        Fault::new(502, why, Reason::Invalid).log(&plan.known);
        return Read::Stop(plan.failed(app, 502), false);
    }
    let (mut is_watched, mut packing) = (false, Vec::new());
    if let Some((number, t)) = plan.inspection.as_mut().filter(|_| !plan.is_judged) {
        let (firewall, watch) = setup.firewall(*number);
        let mut headers = Cow::Borrowed(r.headers);
        if firewall.program.settings.response_body {
            packing = ways(r.all(b"content-encoding")).filter_map(Packing::named).collect();
            packing.reverse();
        }
        if !packing.is_empty() {
            headers.to_mut().retain(|(name, _)| is_for_rules(name, &packing));
        }
        let has_body = r.body != Body::NONE && !upgrades;
        let before = setup.trial(*number).map(|trial| trial.before);
        if firewall.is_slow(3) || firewall.is_slow(4) || before.is_some_and(|before| is_ever_slow(setup, before)) {
            let headers = headers.iter().map(|(name, value)| (name.to_vec(), value.to_vec())).collect();
            let (status, told) = (r.status, Told { start, start_of, used, body, reusable, is_whole });
            return Read::Judge(Box::new(Unjudged { told, headers, packing, status, has_body }));
        }
        let judge = |firewall: &engine::Firewall, watch: &mut engine::Worker, t: &mut Inspection| {
            judge_answer(firewall, watch, t, r.status, &headers, has_body)
        };
        let verdict = judge(firewall, &mut watch.borrow_mut(), t);
        let verdict = plan.second_opinion(verdict, true, |_, firewall, watch, t| judge(firewall, watch, t));
        is_watched = verdict == Verdict::Pass && has_body && plan.wants_answer();
        if let Some(next) = plan.follow(&verdict) {
            plan.keep_nothing();
            return Read::Stop(next, is_whole);
        }
    }
    go_on_with(plan, app, bytes, &r, &Told { start: None, start_of, used, body, reusable, is_whole }, is_watched, packing)
}

/// Shows the head of an answer to the rules. Those for its body have their turn now if they do not get one.
fn judge_answer(
    firewall: &engine::Firewall,
    watch: &mut engine::Worker,
    t: &mut Inspection,
    status: u16,
    headers: &[http::Field],
    has_body: bool,
) -> Verdict {
    match firewall.response_head(watch, t, b"HTTP/1.1", status, headers) {
        Verdict::Pass if !(has_body && t.wants_response_body()) => firewall.response_body(watch, t, None),
        verdict => verdict,
    }
}

/// Has rules that can take long judge the head of an answer, on a thread where no other visitor waits for it.
async fn judge_answer_slowly<'s>(plan: &mut Plan<'s>, app: &'s App, bytes: &[u8], unjudged: Unjudged) -> Read<'s> {
    let Unjudged { told, headers, packing, status, has_body } = unjudged;
    let headers = Arc::new(headers);
    let judge = move |firewall: &engine::Firewall, watch: &mut engine::Worker, t: &mut Inspection| {
        let headers: Vec<_> = headers.iter().map(|(name, value)| (&**name, &**value)).collect();
        judge_answer(firewall, watch, t, status, &headers, has_body)
    };
    if let Some((number, mut t)) = plan.inspection.take() {
        let (rules, first) = (plan.known.setup.live.judge(number), judge.clone());
        let work = move |worker: &mut engine::Worker| (first(rules.firewall(), worker, &mut t), t);
        let Some((verdict, t)) = elsewhere(plan.known.client.ip(), work).await else {
            plan.keep_nothing();
            return Read::Stop(Next::Refuse(503), told.is_whole);
        };
        plan.inspection = Some((number, t));
        let verdict = second_elsewhere(plan, verdict, true, judge).await;
        if let Some(next) = plan.follow(&verdict) {
            plan.keep_nothing();
            return Read::Stop(next, told.is_whole);
        }
    }
    let is_watched = has_body && plan.wants_answer();
    let (mut fields, start) = (http::Fields::aside(), told.start.as_ref());
    // It was read before, and it still says the same.
    match http::response(start.map_or(bytes, |start| start), start.is_none() && plan.known.is_head() && !plan.asks_page, &mut fields) {
        Head::Ok(r) => go_on_with(plan, app, bytes, &r, &told, is_watched, packing),
        _ => Read::Stop(plan.failed(app, 502), false),
    }
}

/// Goes on with an answer whose head may pass.
fn go_on_with<'s>(
    plan: &mut Plan<'s>,
    app: &'s App,
    bytes: &[u8],
    r: &http::Response,
    told: &Told,
    is_watched: bool,
    packing: Vec<Packing>,
) -> Read<'s> {
    let Told { start_of, used, body, reusable, is_whole, .. } = *told;
    let (settings, upgrades) = (plan.settings(), r.status == 101);
    let rules = plan.inspection.as_ref().filter(|_| upgrades).map(|(number, _)| *number);
    let Ok(reading) = Reading::of(&plan.known, rules, plan.upgrade.as_deref(), r) else {
        Fault::new(502, websocket::STRANGE, Reason::Invalid).log(&plan.known);
        return Read::Stop(plan.failed(app, 502), false);
    };
    if let Some(to) = r.header(b"x-accel-redirect").filter(|_| settings.listens_to("x-accel-redirect")) {
        plan.keep_nothing();
        if climbs(to.split(|&c| c == b'?').next().unwrap_or_default()) {
            // The application may have put a name there that a visitor has sent.
            fault::climbs(&plan.known);
            return Read::Stop(Next::Refuse(404), is_whole);
        }
        plan.known.extra.clear();
        let mut lines = Vec::new();
        // Where one leads to the next, what the first has given to a single visitor stays so.
        let before = plan.known.rare.there().and_then(|rare| rare.led_with.take()).unwrap_or_default();
        http::values(&before, b"cache-control")
            .filter(|how| is_for_one(how))
            .for_each(|how| write_field(b"cache-control", how, &mut lines));
        for (name, value) in r.headers.iter() {
            if name.eq_ignore_ascii_case(b"set-cookie") {
                write_field(name, value, &mut plan.known.cookies);
            } else if WITH_A_FILE.iter().any(|wanted| name.eq_ignore_ascii_case(wanted)) {
                write_field(name, value, &mut lines);
            }
        }
        plan.known.rare.own().led_with = Some(lines);
        return Read::Stop(Next::Inside(to.to_vec()), is_whole);
    }
    if is_replaced(&mut plan.known, r) {
        match plan.fill.take() {
            // The next one who asks for it gets the same without the application.
            Some(fill) if is_whole && !is_watched => cached::keep(fill, &bytes[used..]),
            Some(fill) => fill.refuse(),
            None => {}
        }
        return Read::Stop(Next::Refuse(r.status), is_whole);
    }
    let speed = r.header(b"x-accel-limit-rate").filter(|_| settings.listens_to("x-accel-limit-rate"));
    let speed = speed.and_then(|said| str::from_utf8(said).ok()?.trim().parse().ok());
    if start_of.is_some() {
        // The visitor gets it out of the store.
        let answer = Answer { used, body, reusable, is_watched, packing, start_of, speed, ..Answer::with(Sender::NOBODY, r, 0) };
        return Read::Answer(Reused::room().fill(answer));
    }
    let shape = Shape { is_page: plan.asks_page, is_kept: plan.fill.is_some(), age: None };
    match shape.apply(&mut plan.known, app, r, None) {
        Ok(sender) => {
            let ahead = if is_whole || upgrades { 0 } else { ahead::wanted(settings, r) };
            let learner = Learner::new(&plan.known, r);
            Read::Answer(Reused::room().fill(Answer {
                offer: bound::offer(r).filter(|_| app.fcgi().is_none()),
                sender,
                speed: Some(speed.unwrap_or(settings.speed)),
                used,
                body,
                reusable,
                upgrades,
                reading,
                is_watched,
                packing,
                records: None,
                ahead,
                learner,
                start_of,
            }))
        }
        Err(status) => {
            // Others ask for the page without the conditions of this visitor.
            plan.fill = None;
            Read::Stop(Next::Refuse(status), is_whole)
        }
    }
}

/// Whether an answer of this type brings one event after the other.
fn is_events(kind: &[u8]) -> bool {
    config::types::bare(kind).eq_ignore_ascii_case(EVENTS)
}

/// Whether a page for errors is shown in place of this answer.
fn is_replaced(known: &mut Known, r: &http::Response) -> bool {
    let settings = &known.area.settings;
    let is_so = settings.errors_of_app && r.status >= 300 && !known.is_page && route::has_page(settings, r.status);
    if let Some(how) = r.header(b"www-authenticate").filter(|_| is_so) {
        write_field(b"www-authenticate", how, &mut known.extra);
    }
    is_so
}

/// Where an answer comes from, which decides what its head has to say.
struct Shape {
    /// The visitor may have it already, or want only a part of it, and nobody has looked at that yet.
    is_page: bool,
    /// All of it will be in the store.
    is_kept: bool,
    /// How many seconds ago the application has made it, if it was in the store before.
    age: Option<u64>,
}

impl Shape {
    /// Writes the head that the visitor gets, and finds out which part of the body belongs to it.
    fn apply(&self, known: &mut Known, app: &App, r: &http::Response, saved: Option<&cache::Stored>) -> Result<Sender, u16> {
        let ready = known.setup.ready(known.area);
        let length = if let Body::Length(length) = r.body { length } else { u64::MAX };
        let has_parts =
            self.is_kept && length < u64::MAX && r.header(b"accept-ranges").is_none_or(|how| !how.eq_ignore_ascii_case(b"none"));
        let (mut status, mut range) = (r.status, 0..length);
        let changes = Changes::new(known, status, r).filter(|_| status != 206 || !replace::is_in_bytes(r));
        // Nobody can have a changed answer already, because it has no name.
        if self.is_page && status == 200 && known.page_status.is_none() && !known.is_plain() && changes.is_none() {
            let changed = r.header(b"last-modified").and_then(|text| Some((text, clock::read_date(text)?)));
            let offer = Offer { etag: r.header(b"etag"), changed, length: has_parts.then_some(length) };
            (status, range) = files::wanted(known, &offer)?;
        }
        let (is_known, mut head) = (status == 304 && r.status == 200, Text::new());
        let converted = changes.as_ref().is_some_and(|changes| changes.is_converted());
        let advertise = || has_parts && changes.is_none() && r.header(b"accept-ranges").is_none() && !ready.dropped.has(b"accept-ranges");
        let offers = ready.policy_reads_answer && status != 206 && ready.smaller.as_ref().is_some_and(|smaller| smaller.fits(r.status, r));
        if offers || is_known && ready.policy_reads_answer {
            let settings = &known.area.settings;
            visible_lines(known, r.status, r.headers.iter().copied(), |good, lines| {
                tell_charset(settings, converted, lines);
                if r.status == 200 && advertise() {
                    lines.extend_from_slice(b"accept-ranges: bytes\r\n");
                }
                if let Some(age) = self.age.filter(|_| !ready.dropped.has(b"age")) {
                    http::write_count(b"age", age, lines);
                }
                if offers {
                    tell_forms(ready, good, false, r, lines);
                }
            });
        }
        let forms = codings_for(known, r.status, r, !self.is_kept || ready.keeps_personal);
        let codings = forms.filter(|_| status != 206 && !is_known).unwrap_or(Codings::NONE);
        let is_smaller = !codings.is_empty();
        let dropped = match is_known {
            true => &ready.dropped_if_known,
            false if changes.is_some() => &ready.dropped_if_changed,
            false if is_smaller => &ready.dropped_if_smaller,
            false => &ready.dropped,
        };
        // An answer that is the page for an error says so.
        let shown = known.page_status.unwrap_or(status);
        r.write(dropped, is_good(shown), &mut head);
        cookies::change(known, &mut head);
        tell_charset(&known.area.settings, converted, &mut head);
        match status {
            // Whoever gets one knows that there is no body, and no length may be there.
            204 => without(&mut head, b"content-length"),
            206 if r.status == 200 => {
                without(&mut head, b"content-length");
                let (Range { start, end }, last) = (&range, range.end - 1);
                let _ = write!(head, "content-length: {}\r\ncontent-range: bytes {start}-{last}/{length}\r\n", end - start);
            }
            200 if !is_smaller && advertise() => {
                head.extend_from_slice(b"accept-ranges: bytes\r\n");
            }
            _ => {}
        }
        if let Some(protocol) = r.upgrade {
            head.extend_from_slice(b"connection: upgrade\r\n");
            write_field(b"upgrade", protocol, &mut head);
        }
        if let Some(age) = self.age.filter(|_| !ready.dropped.has(b"age")) {
            let _ = write!(head, "age: {age}\r\n");
        }
        if matches!(r.status, 201 | 300..=399)
            && let Some(new) = r.header(b"location").and_then(|to| seen_from_outside(known, app, to))
        {
            without(&mut head, b"location");
            write_field(b"location", &new, &mut head);
        }
        if forms.is_some() {
            tell_forms(ready, is_good(shown), is_smaller && changes.is_none(), r, &mut head);
        }
        if status == 304
            && !ready.dropped.has(b"etag")
            && let Some(tag) = r.header(b"etag")
            && let Cow::Owned(etag) = tags::held(known, tag, is_known && forms.is_some_and(|forms| !forms.is_empty()))
        {
            // The visitor has a compressed copy. The application only knows the length of its original.
            without(&mut head, b"content-length");
            if forms.is_none() {
                tell_forms(ready, is_good(shown), false, r, &mut head);
            }
            without(&mut head, b"etag");
            write_field(b"etag", &etag, &mut head);
        }
        if shown != r.status {
            let end = head.iter().position(|&c| c == b'\n').map_or(0, |end| end + 1);
            head.splice(..end, format!("HTTP/1.1 {shown} {}\r\n", http::reason(shown)).into_bytes());
        }
        add_lines(known, shown, false, &mut head);
        let place = mem::take(&mut known.place);
        // What others may get as well says nothing about this visitor.
        if !place.is_empty() && !self.is_kept && self.age.is_none() && !sticky::is_shared(r) {
            head.extend_from_slice(&place);
        }
        let has_body = !is_known && !(self.is_page && known.is_head());
        let (body, range) = match r.body {
            _ if !has_body => (Body::NONE, 0..0),
            Body::Length(_) => (Body::Length(range.end.min(length) - range.start), range.start..range.end.min(length)),
            other => (other, range),
        };
        let kind = is_smaller.then(|| TextKind::of(r));
        if body == Body::NONE
            && let Some((quickest, _)) = ready.smaller.as_ref().and_then(|smaller| smaller.quickest(codings, kind))
            && let Some(coding) = cached::for_head(saved.filter(|_| changes.is_none()), codings, quickest)
        {
            // Whoever asks only for the head learns how the body would come.
            write_field(b"content-encoding", coding.name().as_bytes(), &mut head);
        }
        let codings = if body == Body::NONE { Codings::NONE } else { codings };
        let changes = changes.filter(|_| body != Body::NONE);
        let body = if changes.is_some() { Body::Chunked } else { body };
        Ok(Sender { head: Some(head), body, range, at: 0, codings, kind, press: None, changes })
    }
}

/// Says how a text is written: in UTF-8 once it is converted, and otherwise as the configuration knows it if nothing else says it.
pub fn tell_charset(settings: &Settings, is_converted: bool, head: &mut Vec<u8>) {
    let Some(charset) = &settings.charset else { return };
    let Some(kind) = http::values(head, b"content-type").next().filter(|kind| route::has_charset(kind)) else { return };
    let (start, stated) = (kind.as_ptr() as usize - head.as_ptr() as usize, charset::stated(kind));
    let end = start + kind.len();
    // A text that nobody could convert is still in its own encoding.
    let recode = settings.recode.as_ref().filter(|_| !is_converted);
    let name = recode.map_or(charset, |recode| &recode.from);
    match stated {
        Some(place) if is_converted || recode.is_some_and(|recode| recode.is_always) => {
            head.splice(start + place.start..start + place.end, name.bytes());
        }
        Some(_) => {}
        None => {
            head.splice(end..end, [b"; charset=", name.as_bytes()].concat());
        }
    }
}

/// Takes the lines of a header out of a head.
fn without(head: &mut Vec<u8>, name: &[u8]) {
    let is_it =
        |line: &[u8]| line.get(..name.len()).is_some_and(|start| start.eq_ignore_ascii_case(name)) && line.get(name.len()) == Some(&b':');
    let lines = head.split_inclusive(|&c| c == b'\n').filter(|line| !is_it(line));
    let new = lines.collect::<Vec<_>>().concat();
    head.clear();
    head.extend_from_slice(&new);
}

/// Where a redirect of an application leads for somebody who only knows this server. Nothing if it is right as it is.
fn seen_from_outside(known: &Known, app: &App, to: &[u8]) -> Option<Vec<u8>> {
    let settings = &known.area.settings;
    let here = |new: &config::value::Text, rest: &[u8]| {
        let mut address = [&known.address(new), rest].concat();
        known.stay_here(Some(new), &mut address);
        address
    };
    let other = settings.redirects.iter().find_map(|(old, new)| match old {
        Fits::Text(old) => to.strip_prefix(&known.filled(old)[..]).map(|rest| here(new, rest)),
        Fits::Pattern(old) => known.with_found(old, to, |known| {
            let mut address = known.address(new);
            known.stay_here(Some(new), &mut address);
            address
        }),
    });
    if other.is_some() {
        return other;
    }
    if !settings.redirects_as_usual {
        return None;
    }
    let (rest, usual) = match to.strip_prefix(b"https://") {
        Some(rest) if app.tls => (rest, ":443"),
        _ => (to.strip_prefix(b"http://")?, ":80"),
    };
    let after = |name: &str| {
        // An application that is told its name without the usual port writes it so too.
        let names = [Some(name), name.strip_suffix(usual)].into_iter().flatten();
        names.filter_map(|name| rest.strip_prefix(name.as_bytes())).find(|rest| matches!(rest.first(), None | Some(b'/' | b'?' | b'#')))
    };
    let member = known.reply.member.as_ref().and_then(|member| after(&member.name));
    let group = || if let To::Group(number) = &app.to { after(&known.setup.config().groups[*number].name) } else { None };
    // Nobody knows any more which of the applications has given an answer that comes from the store.
    let others =
        || group_for(known, app, false).filter(|_| known.reply.member.is_none())?.0.members().iter().find_map(|member| after(&member.name));
    let rest = member.or_else(group).or_else(others)?;
    // A missing path means "/", even when a query or fragment follows the name.
    let missing = !rest.starts_with(b"/");
    let mut address = match &app.path {
        Some(NewPath::Start { skip, by }) => {
            let start = known.path().get(..*skip)?;
            let tail = if missing && by == "/" { rest } else { rest.strip_prefix(by.as_bytes())? };
            [start, tail].concat()
        }
        Some(NewPath::Whole(_)) => return None,
        None if missing => [b"/", rest].concat(),
        None => rest.to_vec(),
    };
    known.stay_here(None, &mut address);
    Some(address)
}

/// Finds the end of an answer's body.
enum Rest {
    Left(u64),
    Chunks(Chunks),
    UntilClose,
    Records(Box<Records>),
}

impl Rest {
    /// Leaves in a part only what belongs to the body. Returns whether the body is complete, and whether more came than that. An empty
    /// part is the end of the connection, unless it is what came together with the head.
    fn take(&mut self, part: &mut Part, with_head: bool) -> io::Result<(bool, bool)> {
        let came = part.len();
        let used = match self {
            Self::Left(left) => {
                let take = (*left).min(came as u64) as usize;
                *left -= take as u64;
                part.shorten(take);
                take
            }
            Self::Chunks(chunks) => {
                if part.bytes_mut().is_none() {
                    *part = Text::from(part.to_vec()).into();
                }
                let (content, used) = chunks.read(part.bytes_mut().unwrap_or_default()).ok_or(ErrorKind::InvalidData)?;
                part.shorten(content);
                used
            }
            Self::UntilClose => return Ok((came == 0 && !with_head, false)),
            Self::Records(records) => {
                // What came with the head is unpacked already.
                if !with_head {
                    records.unpack(part)?;
                    if came == 0 && !records.is_done() {
                        return Err(ErrorKind::UnexpectedEof.into());
                    }
                }
                return Ok((records.cut(part)?, false));
            }
        };
        let is_over = match self {
            Self::Left(left) => *left == 0,
            Self::Chunks(chunks) => chunks.is_done(),
            Self::UntilClose | Self::Records(_) => false,
        };
        if !is_over && came == 0 && !with_head {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        Ok((is_over, used < came))
    }
}

/// What has come of asking an application.
enum Asked<'s> {
    Answer(Reused<Answer>, Part),
    /// No answer, or one that another application may do better.
    Nothing(Fault),
    Again(bool),
    Stop(Next<'s>, bool),
}

/// The applications that may answer, and how they are contacted.
/// Another protocol only follows on HTTP/1.1, so a request that `upgrades` gets a connection of its own.
fn group_for(known: &Known, app: &App, upgrades: bool) -> Option<(Rc<Group>, Contact)> {
    let settings = &known.area.settings;
    let from = settings.app_from.as_ref().and_then(|text| known.ip(text));
    // Scripts would take it for a part of the request.
    let told = settings.app_proxy.filter(|_| app.fcgi().is_none()).map(|version| (version, Some(known.told())));
    let is_translated = app.is_http2() && !upgrades;
    let contact = Contact { secured: None, from, told, is_translated };
    let (group, address) = match &app.to {
        To::Group(number) if !app.tls => return Some((known.setup.groups[*number].clone(), contact)),
        To::Group(number) => (known.setup.groups[*number].clone(), known.setup.config().groups[*number].name.clone()),
        To::Text(text) => {
            let Some(filled) = known.led(text) else {
                fault::leads_away(&app.to, known);
                return None;
            };
            let is_tls = app.tls || filled.starts_with(b"https://");
            let (address, _) = application::split(&filled)?;
            let group = known.setup.other(address.clone(), is_tls)?;
            if !is_tls {
                return Some((group, contact));
            }
            (group, address)
        }
    };
    let name = settings.app_name.as_ref().map(|name| String::from_utf8_lossy(&known.filled(name)).into_owned());
    let client = known.setup.client(settings);
    let client = if app.is_grpc() || is_translated { client.for_http2() } else { client };
    let secured = Some(Secured::new(client, name, &address, &group));
    Some((group, Contact { secured, ..contact }))
}

fn in_time(started: u64, within: Duration) -> bool {
    within.is_zero() || here().now() - started < within.as_millis() as u64
}

/// The last answer counts for the health of the application even when it cannot be retried.
fn note_answer(known: &Known) {
    let (Some(member), status @ 1..) = (&known.reply.member, known.reply.status) else { return };
    if known.area.settings.retry.statuses.contains(&status) {
        let fault = Fault::answered(status, false);
        if fault.is_failure() {
            fault.log(known);
            member.has_failed(|| format!("it answered with {status}"));
            return;
        }
    }
    member.health.has_answered();
}

/// Has a request answered by an application. Returns what is to be done instead if that does not work.
async fn forward<'s>(client: &mut Client<'_>, plan: &mut Plan<'s>, app: &'s App) -> io::Result<Option<Next<'s>>> {
    if app.is_grpc() {
        return Reused::beside(|| grpc::forward(client, plan, app)).await;
    }
    let settings = plan.settings();
    let (retry, times) = (&settings.retry, &settings.times);
    // Whoever changed to HTTP/2 there would talk to the application past all that is looked at here.
    let is_h2c = |name: &[u8]| name.trim_ascii().eq_ignore_ascii_case(b"h2c");
    plan.upgrade = plan.upgrade.take().filter(|names| !names.split(|&c| c == b',').any(is_h2c));
    let rules = plan.inspection.as_ref().map(|(number, _)| *number);
    if websocket::hides_messages(&plan.known, rules, plan.upgrade.as_deref(), plan.body) {
        return Ok(Some(Next::Refuse(400)));
    }
    let Some((group, contact)) = group_for(&plan.known, app, plan.upgrade.is_some()) else { return Ok(Some(plan.failed(app, 502))) };
    hints::tell(client, plan);
    // Others get what goes into the store.
    client.hold(settings.app_finishes || plan.fill.is_some());
    let is_memcached = app.fcgi().is_some_and(|fcgi| fcgi.dialect == Dialect::Memcached);
    if is_memcached && !matches!(plan.known.method(), b"GET" | b"HEAD") {
        return Ok(Some(Next::Refuse(405)));
    }
    if !plan.known.gets && !plan.is_spent {
        let length = if let Body::Length(length) = plan.body { Some(length) } else { None };
        let (has_to_end, most) = plan.hold_for(app);
        if length.map_or(most > 0, |length| length <= most && length > plan.has_come()) {
            let hold = Hold { most, memory: IN_MEMORY, otherwise: if has_to_end { MOST_HELD } else { 0 }, packed: None };
            match Reused::beside(|| hold_body(client, plan, hold)).await? {
                Ok(false) if has_to_end => {
                    let detail =
                        format!("The application has to know the length, and no more than {MOST_HELD} bytes are held to count them.");
                    why::because(&mut plan.known, why::Kind::Upload, None, detail);
                    return Ok(Some(Next::Refuse(413)));
                }
                Ok(_) => {}
                Err(413) => return Ok(Some(too_large(plan, None))),
                Err(status) => return Ok(Some(Next::Refuse(status))),
            }
        }
    }
    // What is here as a whole goes at once, and can go again.
    let whole = plan.known.gets || plan.is_together();
    let mut request = match outgoing(plan, app, whole) {
        Ok(request) => request,
        Err(status) => return Ok(Some(Next::Refuse(status))),
    };
    let is_repeatable = whole && (plan.known.is_safe() || retry.unsafe_too);
    let key = group.key().map_or(Vec::new(), |text| plan.known.filled(text));
    // An application that signs in connections has to find the visitor on the one that it knows.
    let seat = plan.known.seat().filter(|_| matches!(client, Client::One(_)));
    let bound = seat.as_ref().and_then(|seat| seat.place_in(&group));
    let signs_in = app.fcgi().is_none() && !contact.is_translated && bound::signs_in(&plan.known);
    let most = if signs_in && bound.is_some() {
        // Nobody else knows the first half of it.
        1
    } else if retry.tries == 0 {
        group.members().len()
    } else {
        retry.tries as usize
    };
    let started = here().now();
    let own = group.own(&plan.known);
    let (mut tried, mut tries, mut status) = (Tried::default(), 0, 502);
    let mut again = None;
    loop {
        let is_again = again.is_some();
        // From here on it counts as busy, so that nobody ends it.
        let mut chosen = again.take().map_or_else(|| group.choose(&key, &tried, bound.or(own)), Ok);
        if matches!(chosen, Err(Refused::Full)) && group.has_queue() {
            chosen = Reused::beside(|| unless_gone(client, false, group.wait(&key, &tried, bound.or(own)))).await?;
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
                return Ok(Some(plan.failed(app, status)));
            }
        };
        let member = &busy.0;
        plan.known.place = group.cookie(&plan.known, own, number, &tried);
        let since = (plan.known.setup.counts() || member.is_timed()).then(Instant::now);
        plan.known.reply = Reply { member: Some(member.clone()), since, ..Reply::default() };
        if !is_again {
            all_heard().await;
        }
        let used =
            if is_again { None } else { seat.as_ref().and_then(|seat| seat.take(member, &contact)).or_else(|| member.used(&contact)) };
        let is_fresh = used.is_none();
        let link = match used {
            Some(link) => Ok(link),
            None => member.connect(times.connect, &contact).await,
        };
        let has_left = link.is_ok() && !busy.is_over();
        let fault = match link {
            _ if busy.is_over() => Fault::ended(),
            Err(e) => Fault::away(&e, times.connect),
            Ok(link) => {
                plan.known.reply.connected = here().now() - started;
                here().limit(times.app_send);
                plan.is_sent = whole;
                if signs_in {
                    bound::reserve(client, &plan.known, &link);
                }
                link.start_to_send(request, false);
                let has_others = is_repeatable && tries + 1 < most && group.has_more(&tried, number);
                let wait = app.fcgi().filter(|fcgi| fcgi.keeps && is_fresh && !is_memcached).map(|_| member.wait());
                let retry_since = has_others.then_some(started);
                let asked = match busy.unless_over(pin!(ask(client, plan, app, &link, whole, retry_since))).await {
                    Err(_) if busy.is_over() => {
                        // Nothing of the request may still be on its way when somebody else gets it.
                        net::shut(link.as_raw_fd(), true);
                        Asked::Nothing(Fault::ended())
                    }
                    asked => asked?,
                };
                drop(wait);
                plan.known.reply.count(plan.known.is_copy);
                match asked {
                    Asked::Answer(answer, part) => {
                        note_answer(&plan.known);
                        plan.known.reply.head = here().now() - started;
                        if let Some(is_all) = answer.offer.filter(|_| !contact.is_translated) {
                            bound::reserve(client, &plan.known, &link);
                            // Where many requests share a connection, nobody can sign in like that.
                            if is_all && matches!(client, Client::Many(many) if many.send_back()) {
                                return Ok(None);
                            }
                        }
                        // Whoever waits for an application does not hold the room for its answer yet.
                        let result = Reused::room().fill(deliver(client, plan, app, busy, link, answer, part)).await;
                        let ended = plan.known.reply.ended.take().unwrap_or_else(|| here().now());
                        plan.known.reply.whole = ended - started;
                        return result;
                    }
                    Asked::Again(asks_page) => {
                        plan.asks_page = asks_page;
                        if !asks_page {
                            (plan.fill, plan.old) = (None, None);
                        }
                        request = match outgoing(plan, app, whole) {
                            Ok(request) => request,
                            Err(status) => return Ok(Some(Next::Refuse(status))),
                        };
                        again = Some((number, busy));
                        continue;
                    }
                    Asked::Stop(next, is_whole) => {
                        note_answer(&plan.known);
                        let is_free = is_whole && plan.is_sent && !link.is_sending();
                        give_back(member, link, is_free, None);
                        return Ok(Some(next));
                    }
                    Asked::Nothing(fault) => {
                        let is_free = fault.is_whole && plan.is_sent && !link.is_sending();
                        request = link.take_back().await;
                        // What went out was encrypted for this connection only.
                        if link.is_secure()
                            && let Ok(anew) = outgoing(plan, app, whole)
                        {
                            request = anew;
                        }
                        // It may have closed the connection before it saw the request.
                        if !is_fresh && is_repeatable && fault.status == 502 && !fault.is_answer() && !busy.is_over() {
                            again = Some((number, busy));
                            continue;
                        }
                        give_back(member, link, is_free, None);
                        fault
                    }
                }
            }
        };
        status = fault.status;
        fault.log(&plan.known);
        if !fault.is_failure() {
            member.health.has_answered();
        } else if !busy.is_over() {
            member.has_failed(|| if fault.why().is_empty() { format!("it answered with {status}") } else { fault.why().to_owned() });
        }
        tries += 1;
        let is_wanted = match status {
            _ if fault.is_answer() => true,
            504 => retry.on_timeout,
            _ => retry.on_failure || retry.statuses.contains(&status),
        };
        if !is_wanted || !in_time(started, retry.time) || tries >= most || has_left && !is_repeatable {
            return Ok(Some(plan.failed(app, status)));
        }
        tried.insert(number);
    }
}

/// What an application is sent. Or the status for the visitor, if its protocol has no way to say all of that.
fn outgoing(plan: &mut Plan<'_>, app: &App, whole: bool) -> Result<Part, u16> {
    let request = match app.fcgi() {
        Some(fcgi) => {
            if let Some(key) = &fcgi.key {
                let mut text = Vec::new();
                plan.known.fill(key, &mut text);
                plan.rare.own().key = memcached::key(&text).ok_or(404u16)?;
            }
            plan.number = script::number(fcgi.keeps);
            script::request(plan, app, fcgi, whole).map(Part::from)
        }
        None => Ok(complete(plan, app, whole).into()),
    };
    if give_up(plan).is_some() { Err(500) } else { request }
}

/// The request as it is sent: with what it says about its body, and with the body if all of it is here.
fn complete(plan: &mut Plan<'_>, app: &App, whole: bool) -> Text {
    let mut text = plan.text.take().unwrap_or_else(|| {
        // It was meant for somebody else first.
        let mut fields = http::Fields::aside();
        http::request_again(&plan.known.head, &mut fields).map_or_else(Text::new, |r| request_for(&plan.known, &r, app, plan.asks_page))
    });
    if let Some(old) = &plan.old {
        let is_known = [(&b"if-none-match"[..], old.etag()), (b"if-modified-since", old.last_modified())];
        is_known.iter().filter_map(|(name, value)| Some((name, (*value)?))).for_each(|(name, value)| write_field(name, value, &mut text));
    }
    if let Some(section) = &plan.section {
        section.headers().for_each(|(name, value)| write_field(name, &value, &mut text));
    }
    if let Some(protocol) = &plan.upgrade {
        text.extend_from_slice(b"connection: upgrade\r\n");
        write_field(b"upgrade", protocol, &mut text);
    }
    let has_body = !plan.known.gets;
    // The application learns where the body ends, whatever the configuration makes of that line. It would take the rest for a request.
    let is_open = |text: &Text| !http::lines(text).any(|(name, _)| name.eq_ignore_ascii_case(b"content-length"));
    if has_body && (plan.in_chunks || plan.body != Body::NONE && is_open(&text)) {
        match plan.body {
            Body::Length(length) => drop(write!(text, "content-length: {length}\r\n")),
            _ => text.extend_from_slice(b"transfer-encoding: chunked\r\n"),
        }
    }
    text.extend_from_slice(b"\r\n");
    if whole && has_body {
        text.extend_from_slice(&plan.held);
    }
    text
}

/// Waits for the head of an answer, and sends the body of the request before if there is more of it.
async fn ask<'s>(
    client: &mut Client<'_>,
    plan: &mut Plan<'s>,
    app: &'s App,
    link: &Socket,
    whole: bool,
    retry_since: Option<u64>,
) -> io::Result<Asked<'s>> {
    let time = plan.settings().times.answer;
    let came = if whole {
        first_words(client, link, time).await?
    } else {
        let framing = match app.fcgi().map(|fcgi| fcgi.dialect) {
            Some(Dialect::FastCgi) => Framing::Records(plan.number),
            // The length is known, because a body in chunks was taken in as a whole before.
            Some(_) => Framing::Plain,
            None => Framing::of(plan.body),
        };
        let answer = Reused::beside(|| send_body(client, plan, link, framing, app.fcgi().is_none())).await?;
        // An early answer ends the upload before there is a complete copy.
        plan.copying = None;
        answer
    };
    let mut part = match came {
        Ok(part) if part.is_empty() => return Ok(Asked::Nothing(Fault::closed())),
        Ok(part) => part,
        Err(Fault { status: 413, .. }) => return Ok(Asked::Stop(too_large(plan, None), false)),
        Err(Fault { status: status @ (400 | 408), .. }) => return Ok(Asked::Stop(Next::Refuse(status), false)),
        Err(fault) => return Ok(Asked::Nothing(fault)),
    };
    let mut records = app.fcgi().map(|fcgi| Box::new(Records::new(plan, fcgi)));
    if records.as_mut().is_some_and(|records| records.unpack(&mut part).is_err()) {
        return Ok(Asked::Nothing(Fault::strange(true)));
    }
    loop {
        if let Some(records) = &mut records {
            match records.write_head(&mut part, plan.known.is_head() && !plan.asks_page) {
                Ok(true) => {}
                Ok(false) if records.is_done() => return Ok(Asked::Nothing(records.why_not())),
                Ok(false) => {
                    match from_app(client, link).await? {
                        Ok(more) if more.is_empty() => return Ok(Asked::Nothing(Fault::closed())),
                        Ok(mut more) => {
                            if records.unpack(&mut more).is_err() {
                                return Ok(Asked::Nothing(Fault::strange(true)));
                            }
                            part.append(&more);
                        }
                        Err(e) => return Ok(Asked::Nothing(Fault::silent(&e, time))),
                    }
                    continue;
                }
                Err(fastcgi::Error::HeadTooLong) => return Ok(Asked::Nothing(Fault::garbled(true))),
                Err(_) => {
                    let why = "the script has written something else in front of its headers. Its own log may say what";
                    return Ok(Asked::Nothing(Fault::new(502, why, Reason::Invalid)));
                }
            }
        }
        let is_missing = records.as_ref().is_some_and(|records| records.is_missing());
        let mut read = read_answer(plan, app, &part, retry_since);
        if let Read::Judge(unjudged) = read {
            read = Reused::beside(|| judge_answer_slowly(plan, app, &part, *unjudged)).await;
        }
        match read {
            // Without a page, the visitor gets the one of this server, or what the line "errors" names.
            Read::Answer(_) if is_missing => {
                return Ok(Asked::Stop(Next::Refuse(404), records.is_some_and(|records| records.is_free())));
            }
            Read::Answer(mut answer) => {
                part.skip(answer.used);
                answer.reusable |= records.is_some();
                answer.records = records;
                return Ok(Asked::Answer(answer, part));
            }
            Read::Stop(next, is_whole) => {
                return Ok(Asked::Stop(next, is_whole && records.is_none_or(|records| records.is_free())));
            }
            Read::Elsewhere(status, is_whole) => {
                let is_whole = is_whole && records.is_none_or(|records| records.is_free());
                return Ok(Asked::Nothing(Fault::answered(status, is_whole)));
            }
            Read::Again(asks_page) => return Ok(Asked::Again(asks_page)),
            Read::Interim(used) => {
                hints::hand_on(client, &plan.known, &part[..used]);
                part.skip(used);
                if !part.is_empty() {
                    continue;
                }
            }
            Read::Partial => {}
            Read::Judge(_) => unreachable!("judged above"),
        }
        link.confirm();
        // A reply can start while the upload is still using its own timeout.
        // From here on we are waiting for the application to send more of the head.
        here().limit(time);
        match from_app(client, link).await? {
            Ok(more) if more.is_empty() => return Ok(Asked::Nothing(Fault::closed())),
            Ok(more) if part.is_empty() => part = more,
            Ok(more) => part.append(&more),
            Err(e) => return Ok(Asked::Nothing(Fault::silent(&e, time))),
        }
    }
}

/// The rest of an answer, which is still coming from its application.
struct Source {
    busy: Busy,
    link: Box<Connected>,
    rest: Rest,
    reusable: bool,
    /// Of the whole answer with its head, as far as it says what kind of buffer the next one needs.
    length: Option<u64>,
    /// How long the application may be silent.
    time: Duration,
    learner: Option<Box<Learner>>,
}

impl Source {
    /// Leaves in a part only what belongs to the body, and returns whether that is the end of it.
    fn take(&mut self, part: &mut Part, with_head: bool) -> io::Result<bool> {
        let (is_last, more) = self.rest.take(part, with_head)?;
        self.reusable &= !more;
        if self.learner.as_mut().is_some_and(|learner| learner.read(part, is_last)) {
            self.learner = None;
        }
        Ok(is_last)
    }

    /// The next part of the body, and whether it is the last one.
    async fn next(&mut self) -> io::Result<(Part, bool)> {
        here().limit(self.time);
        let mut part = self.busy.unless_over(pin!(self.link.receive())).await?;
        let is_last = self.take(&mut part, false)?;
        Ok((part, is_last))
    }

    /// The same if it is there already. A patient one also waits for what is just coming in.
    async fn soon(&mut self, is_patient: bool) -> Option<io::Result<(Part, bool)>> {
        let patience = async {
            give_way().await;
            if is_patient {
                sleep(SOON).await;
            }
        };
        match first_of(pin!(self.next()), pin!(patience)).await {
            Either::First(next) => Some(next),
            Either::Second(()) => None,
        }
    }

    fn give_back(self) {
        let Self { busy, link, rest, reusable, length, time, .. } = self;
        let Rest::Records(mut records) = rest else { return give_back(&busy.0, link, reusable, length) };
        if records.is_done() {
            return give_back(&busy.0, link, reusable && records.is_free(), length);
        }
        // The visitor has the whole answer, but the script may still have something to do. Without the connection it would be stopped.
        here().spawn(async move {
            while !records.is_done() {
                here().limit(time);
                let Ok(mut part) = link.receive().await else { return };
                if part.is_empty() || records.unpack(&mut part).is_err() {
                    return;
                }
            }
            give_back(&busy.0, link, reusable && records.is_free(), length);
        });
    }
}

/// Where the rest of an answer comes from.
enum Feed {
    /// Right from the application. It waits until the visitor has taken what came before.
    App(Source),
    /// Another task reads it.
    Ahead(Taker),
    /// All of it is here.
    Over,
}

impl Feed {
    async fn next(&mut self) -> io::Result<(Part, bool)> {
        match self {
            Self::App(source) => source.next().await,
            Self::Ahead(taker) => taker.next().await,
            Self::Over => Ok((Part::EMPTY, true)),
        }
    }

    /// The same if it is there already.
    async fn soon(&mut self) -> Option<io::Result<(Part, bool)>> {
        match self {
            Self::App(source) => source.soon(false).await,
            Self::Ahead(taker) => taker.soon().await,
            Self::Over => None,
        }
    }

    /// Lets go of the application, which has nothing more to do here, and notes since when.
    fn note(&mut self, known: &mut Known) {
        match mem::replace(self, Self::Over) {
            Self::App(source) => source.give_back(),
            Self::Ahead(taker) => known.reply.ended = taker.ended(),
            Self::Over => return,
        }
        known.reply.ended = known.reply.ended.or_else(|| Some(here().now()));
    }
}

/// Passes on an answer whose head is here. Returns what is to be done instead if the rules do not let its body through.
async fn deliver<'s>(
    client: &mut Client<'_>,
    plan: &mut Plan<'s>,
    app: &'s App,
    busy: Busy,
    link: Box<Connected>,
    answer: Reused<Answer>,
    mut part: Part,
) -> io::Result<Option<Next<'s>>> {
    let time = plan.settings().times.answer;
    let Answer { speed, mut sender, body, reusable, upgrades, reading, is_watched, packing, records, ahead, learner, start_of, .. } =
        answer.take();
    // A continuation of a file in parts keeps the allowance of the same response.
    if start_of.is_none()
        && let Some(speed) = speed
    {
        client.pace(speed, plan.settings().speed_after);
    }
    if upgrades {
        let head = sender.head.take().unwrap_or_else(Text::new);
        let own = &plan.settings().times;
        let times = (own.websocket.unwrap_or_else(|| time.max(SILENCE)), own.half_closed);
        // This may go on for days, and the rules have seen all of the request.
        plan.conclude().await;
        let reading = reading.map(|reading| (reading, &plan.known));
        busy.unless_over(pin!(Reused::beside(|| tunnel(client, head, part, &link, times, reading)))).await?;
        return Ok(None);
    }
    let rest = match (records, body) {
        (Some(records), _) => Rest::Records(records),
        (None, Body::Length(length)) => Rest::Left(length),
        (None, Body::Chunked) => Rest::Chunks(Chunks::default()),
        (None, Body::UntilClose) => Rest::UntilClose,
    };
    // What is encrypted has to be copied anyway, and does not stay in its buffer. So as much as possible comes and goes at once.
    let is_sealed = matches!(client, Client::One(one) if one.is_secure());
    // Otherwise the start of a large answer is short, so that the rest does not have to be copied.
    let length = if let Body::Length(length) = body { Some(length + 512).filter(|&whole| is_sealed || whole <= LARGE) } else { Some(0) };
    // An answer that came before the whole request did ends the connection it came on.
    let reusable = reusable && plan.is_sent && !link.is_sending();
    let mut source = Source { busy, link, rest, reusable, length, time, learner };
    let mut last = match source.take(&mut part, true) {
        Ok(is_last) => is_last,
        // Nothing has been sent yet, so the visitor can still be told.
        Err(e) => return Ok(Some(broken(plan, app, &e))),
    };
    if !last && part.len() < CONFIRMED {
        source.link.confirm();
    }
    if is_watched {
        match Reused::beside(|| inspect_answer(plan, app, &mut source, &mut part, &packing, last)).await? {
            Ok(is_last) => last = is_last,
            Err(next) => return Ok(Some(next)),
        }
    }
    if let Some(total) = start_of {
        return Ok(Some(parts::begin(plan, app, source, part, last, total, speed)));
    }
    if !sender.codings.is_empty() {
        source.link.kind.set(Kind::Long);
        let mut place = client.place();
        while !last && part.len() < TOGETHER && place.as_ref().is_none_or(Waiting::has_room) {
            match source.soon(true).await {
                Some(Ok((more, is_last))) => {
                    place.iter_mut().for_each(|place| place.grow(more.len()));
                    part.append(&more);
                    last = is_last;
                }
                Some(Err(e)) => return Ok(Some(broken(plan, app, &e))),
                None => break,
            }
        }
    }
    let mut fills_in = sender.changes.as_ref().is_some_and(|changes| changes.fills_in) && !matches!(client, Client::Nobody);
    if fills_in {
        // A page is filled in once all of it is here.
        source.link.kind.set(Kind::Long);
        while !last && part.len() <= includes::LONGEST_PAGE {
            match source.next().await {
                Ok((more, is_last)) => {
                    part.append(&more);
                    last = is_last;
                }
                Err(e) => return Ok(Some(broken(plan, app, &e))),
            }
        }
        if !last || part.len() > includes::LONGEST_PAGE {
            fills_in = false;
            includes::leave(&plan.known);
        }
    }
    plan.known.reply.size = part.len() as u64;
    let mut fill = plan.fill.take();
    if fill.is_some() {
        part = cached::add(&mut fill, part);
    }
    if last {
        source.give_back();
        let page = fill.and_then(|fill| fill.commit(here().time()));
        if let Some(page) = page.filter(|_| !sender.codings.is_empty() && !matches!(client, Client::Nobody)) {
            // The next visitor gets the same form.
            let whole = Whole::Page(page, cached::store(&plan.known).cloned());
            Reused::beside(|| send_smaller(client, &mut plan.known, whole, sender)).await?;
            return Ok(None);
        }
        if fills_in {
            Reused::beside(|| includes::send(client, &mut plan.known, &part, b"", sender)).await?;
        } else {
            sender.send(client, &mut plan.known, part, Then::Nothing).await?;
        }
        return Ok(None);
    }
    let setup = plan.known.setup;
    let finishes = plan.settings().app_finishes;
    if matches!(client, Client::Nobody) && (finishes || fill.is_some()) {
        let _ = Reused::beside(|| ahead::finish(source, fill, &setup.live.temporary)).await.inspect_err(|e| fault::cut(&plan.known, e));
        return Ok(None);
    }
    if fill.is_none() && (sender.range.is_empty() || matches!(client, Client::Nobody)) {
        // Nobody wants the body. To end the connection costs less than to read all that is still coming.
        if finishes {
            here().spawn(ahead::leave(source, &setup.live.temporary));
        }
        sender.send(client, &mut plan.known, Part::EMPTY, Then::Nothing).await?;
        return Ok(None);
    }
    let may_read_ahead = ahead > 0 && !client.is_paced();
    let room = || Room::new(ahead, &setup.live.temporary);
    let mut patience = Patience::new(ahead);
    let mut feed = if fill.is_some() {
        // Others may want the same page, and they do not wait for this visitor.
        Feed::Ahead(ahead::begin(source, fill, room(), finishes))
    } else if let Client::One(one) = client
        && let Rest::Left(left) = &mut source.rest
        && !finishes
        && *left > LARGE / 2
        && sender.range == (0..part.len() as u64 + *left)
        && sender.codings.is_empty()
        && sender.changes.is_none()
        && one.takes_a_pipe()
        && !source.link.is_secure()
    {
        let (head, before) = (sender.head.take().unwrap_or_else(Text::new), *left);
        let sent = one.pump(head, part, &source.link, left, time, (ahead > 0).then_some(&mut patience));
        let sent = source.busy.unless_over(pin!(sent)).await;
        plan.known.reply.size += before - *left;
        let rest = sent.inspect_err(|e| {
            if socket::is_of_source(e) {
                fault::cut(&plan.known, e)
            }
        })?;
        let Some(rest) = rest else {
            source.reusable &= source.link.is_empty();
            source.give_back();
            return Ok(None);
        };
        sender.at = sender.range.end - *left - rest.len() as u64;
        (part, last) = (rest, *left == 0);
        Feed::Ahead(ahead::begin(source, None, room(), finishes))
    } else {
        source.link.kind.set(if is_sealed { widest() } else { Kind::Long });
        Feed::App(source)
    };
    loop {
        if last {
            feed.note(&mut plan.known);
        }
        let has_room = client.place().is_none_or(|place| place.has_room());
        let next = if last || sender.codings.is_empty() || !has_room { None } else { feed.soon().await };
        let then = match next {
            _ if last => Then::Nothing,
            Some(Ok(_)) => Then::More,
            _ => Then::Pause,
        };
        let is_done = {
            let mut sending = pin!(sender.send(client, &mut plan.known, part, then));
            match feed {
                Feed::App(source) if may_read_ahead && !matches!(next, Some(Ok((_, true)) | Err(_))) => {
                    // Nobody knows how much is left if the application has not said so.
                    let left = if let Rest::Left(left) = source.rest { left } else { 0 };
                    match patience.wait(sending.as_mut(), left).await {
                        Some(is_done) => {
                            feed = Feed::App(source);
                            is_done
                        }
                        None => {
                            feed = Feed::Ahead(ahead::begin(source, None, room(), finishes));
                            sending.await
                        }
                    }
                }
                Feed::App(ref source) => source.busy.unless_over(sending).await,
                _ => sending.await,
            }
        };
        if let Feed::Ahead(taker) = &feed
            && let Some(line) = taker.trouble()
        {
            fault::say(line, &plan.known);
        }
        if !matches!(is_done, Ok(false)) {
            // The visitor has all that he wanted, or is gone.
            if let Feed::App(source) = feed
                && finishes
            {
                here().spawn(ahead::leave(source, &setup.live.temporary));
            }
            return is_done.map(|_| None);
        }
        let next = if let Some(next) = next { next } else { feed.next().await };
        (part, last) = next.inspect_err(|e| fault::cut(&plan.known, e))?;
        plan.known.reply.size += part.len() as u64;
    }
}

/// Whether the rules hear of this line of an answer. They read the text of a packed one, and would leave it out if they knew.
fn is_for_rules(name: &[u8], packing: &[Packing]) -> bool {
    packing.is_empty() || !name.eq_ignore_ascii_case(b"content-encoding")
}

/// Holds an answer until the rules have seen as much of its body as they want to. Returns whether that was all of it.
async fn inspect_answer<'s>(
    plan: &mut Plan<'s>,
    app: &'s App,
    source: &mut Source,
    part: &mut Part,
    packing: &[Packing],
    mut last: bool,
) -> io::Result<Result<bool, Next<'s>>> {
    let setup = plan.known.setup;
    let Some((number, t)) = &mut plan.inspection else { return Ok(Ok(last)) };
    let (firewall, watch) = setup.firewall(*number);
    let limit = firewall.program.settings.response_limit;
    while !last && part.len() <= limit {
        match source.next().await {
            Ok((next, is_last)) => {
                last = is_last;
                part.append(&next);
            }
            Err(e) => return Ok(Err(broken(plan, app, &e))),
        }
    }
    // One byte more than the rules read tells them that there is more. What is not packed, whatever it says, is read as it is.
    let mut text: Option<Vec<u8>> = None;
    for way in packing {
        let inner = way.unpack(text.as_deref().unwrap_or(part), limit.saturating_add(1));
        if inner.is_empty() {
            break;
        }
        text = Some(inner);
    }
    let seen = text.as_deref().unwrap_or(part);
    let mut verdict = if firewall.is_slow(4) {
        let (number, mut t, seen, judge) = (*number, mem::take(t), seen.to_vec(), setup.live.judge(*number));
        let client = plan.known.client.ip();
        let work = move |worker: &mut engine::Worker| (judge.firewall().response_body(worker, &mut t, Some(&seen)), t);
        let Some((verdict, t)) = elsewhere(client, work).await else {
            plan.inspection = None;
            plan.keep_nothing();
            return Ok(Err(Next::Refuse(503)));
        };
        plan.inspection = Some((number, t));
        verdict
    } else {
        firewall.response_body(&mut watch.borrow_mut(), t, Some(seen))
    };
    if verdict != Verdict::Pass && plan.is_on_trial() {
        let reply = &plan.known.reply;
        let colons = reply.lines.split(|&byte| byte == b'\n').filter_map(|line| Some((line, line.iter().position(|&byte| byte == b':')?)));
        let fields = colons.map(|(line, at)| (line[..at].to_vec(), line[at + 1..].trim_ascii().to_vec()));
        let fields: Vec<_> = fields.filter(|(name, _)| is_for_rules(name, packing)).collect();
        let (status, seen) = (reply.status, seen.to_vec());
        let answer = move |firewall: &engine::Firewall, watch: &mut engine::Worker, t: &mut Inspection| {
            let headers: Vec<_> = fields.iter().map(|(name, value)| (&**name, &**value)).collect();
            match firewall.response_head(watch, t, b"HTTP/1.1", status, &headers) {
                Verdict::Pass => firewall.response_body(watch, t, Some(&seen)),
                verdict => verdict,
            }
        };
        verdict = second_elsewhere(plan, verdict, true, answer).await;
    }
    let next = plan.follow(&verdict);
    if next.is_some() {
        plan.keep_nothing();
    }
    Ok(next.map_or(Ok(last), Err))
}

/// The largest buffers there are for an answer.
fn widest() -> Kind {
    if here().make_buffers(Kind::Large).is_ok() { Kind::Large } else { Kind::Long }
}

/// Keeps a connection for the next request. The next answer will probably be as long as this one.
fn give_back(member: &Rc<Member>, link: Box<Connected>, reusable: bool, length: Option<u64>) {
    if reusable {
        link.kind.set(match length {
            Some(length) if length > LARGE => widest(),
            Some(length) => Kind::fitting(Some(length)),
            None => Kind::Short,
        });
        member.keep(link);
    }
}

fn status_of(error: &io::Error) -> u16 {
    if error.kind() == ErrorKind::TimedOut { 504 } else { 502 }
}

/// What is done if an answer breaks off before anything of it was sent. The visitor can still be told.
fn broken<'s>(plan: &mut Plan<'s>, app: &'s App, error: &io::Error) -> Next<'s> {
    fault::cut(&plan.known, error);
    plan.failed(app, status_of(error))
}

/// Passes on everything in both directions until both sides are done, or nothing has come for too long. The second time counts once one
/// side is done. With `reading`, the rules read what the visitor says.
async fn tunnel(
    client: &mut Client<'_>,
    head: Text,
    first: Part,
    link: &Socket,
    times: (Duration, Duration),
    reading: Option<(Reading, &Known<'_>)>,
) -> io::Result<()> {
    let mut frames = Frames::default();
    if reading.is_some() {
        frames.follow(&first);
    }
    match (client, reading) {
        (Client::One(client), None) => {
            let held = client.start_tunnel(head, first).await?;
            link.send(held, false).await?;
            pump_both(&client.socket, link, times).await
        }
        (Client::One(client), Some((reading, known))) => {
            let held = client.start_tunnel(head, first).await?;
            Reused::beside(|| websocket::pump((&client.socket, link), known, reading, held, frames, times)).await
        }
        (Client::Many(client), None) => {
            client.start_tunnel(head, first, times.0).await?;
            pump_both(*client, link, times).await
        }
        (Client::Many(client), Some((reading, known))) => {
            client.start_tunnel(head, first, times.0).await?;
            Reused::beside(|| websocket::pump((*client, link), known, reading, Part::EMPTY, frames, times)).await
        }
        (Client::Nobody | Client::Aside(_), _) => Ok(()),
    }
}
