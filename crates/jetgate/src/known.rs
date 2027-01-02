//! What is known about a request, and the texts that are filled in with it.
use crate::{
    application::{self, Member, Seat},
    clock,
    exchange::fault,
    files::{Entry, What},
    guard,
    http::{self, Places, values},
    limits::Attempt,
    links::Rule,
    part::Text as Bytes,
    reuse::{Empty, Seldom},
    runtime::here,
    secure::Secure,
    setup::Setup,
    signature, signin,
    token::Checked,
    told::Told,
    why::Why,
};
use config::{
    model::{Answer, Area, Ask, Asked, ByMethod, CopyTo, Links, Net, Purge, Settings, Signed, Site, To, Token},
    pattern::Pattern,
    spelling::is_about_slash,
    tree::At,
    value::{Piece, Text, Value},
};
use firewall::{engine::Purpose, memory::network, transform::url_decode};
use std::{
    cell::{Cell, OnceCell, RefCell},
    collections::VecDeque,
    hash::{BuildHasher, Hasher, RandomState},
    io::Write,
    mem,
    net::{IpAddr, SocketAddr},
    rc::Rc,
    time::Instant,
};
use tls::Identity;

pub mod again;
mod apart;
pub use apart::{Reading, as_read, unescaped};

/// The forms of a folder listing or a built-in error.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Html,
    Json,
    Plain,
}

/// What is known about a connection.
#[derive(Clone)]
pub struct Visitor {
    /// Where it comes from, and the address that it reached.
    pub peer: SocketAddr,
    pub server: SocketAddr,
    /// What the server in front has said about it, if the door is only for such servers.
    pub told: Option<Box<Told>>,
    pub door: u32,
    pub number: u64,
    pub requests: Cell<u64>,
    /// What is known about its encryption.
    pub secure: Option<Box<Secure>>,
    /// The main block of the site whose answers have said last that HTTP/3 is there too.
    pub told_quic: Cell<u32>,
    pub seat: Reserved,
}

/// The connection to an application that has signed in the one of the visitor as a whole. Work that goes on without the visitor has none.
#[derive(Default)]
pub struct Reserved(Cell<Option<Rc<Seat>>>);

impl Clone for Reserved {
    fn clone(&self) -> Self {
        Self::default()
    }
}

impl Reserved {
    fn get(&self) -> Option<Rc<Seat>> {
        let seat = self.0.take();
        self.0.set(seat.clone());
        seat
    }

    pub fn set(&self, seat: Rc<Seat>) {
        self.0.set(Some(seat));
    }
}

impl Visitor {
    /// Somebody of whom nothing more is known yet.
    pub fn new(peer: SocketAddr, server: SocketAddr) -> Self {
        Self {
            peer,
            server,
            told: None,
            door: 0,
            number: 1,
            requests: Cell::new(0),
            secure: None,
            told_quic: Cell::new(u32::MAX),
            seat: Reserved::default(),
        }
    }

    /// Between whom the connection is: what the server in front has said with the PROXY protocol, if it is one of the `trusted`. Whoever
    /// reaches such a door is believed if no line is about that.
    pub fn way(&self, trusted: Option<&Vec<Net>>) -> Told {
        let is_believed = || trusted.is_none_or(|trusted| trusted.iter().any(|net| net.holds(self.peer.ip())));
        let said = self.told.as_deref().filter(|_| is_believed());
        said.copied().unwrap_or(Told { from: self.peer, to: self.server })
    }

    /// Where it comes from, as far as the connection itself says so.
    pub fn origin(&self, trusted: Option<&Vec<Net>>) -> SocketAddr {
        self.way(trusted).from
    }

    /// The address that it has asked for, which may be that of the server in front.
    pub fn reached(&self, trusted: Option<&Vec<Net>>) -> SocketAddr {
        self.way(trusted).to
    }
}

/// What the last pattern found.
#[derive(Clone, Default)]
struct Groups {
    text: Vec<u8>,
    ends: Vec<usize>,
    /// It has looked at the path, so all of it is decoded.
    is_of_path: bool,
}

/// What a name stands for that the configuration has made.
#[derive(Clone, Default, PartialEq)]
struct Slot {
    text: Vec<u8>,
    /// It is the path of the visitor or a part of it, so it is decoded.
    is_of_path: bool,
    /// All of it stands in the configuration.
    is_ours: bool,
    /// As an address, it leads somewhere else than the configuration says.
    leads_away: bool,
    /// A service has said it on a way that the request went before.
    is_told: bool,
    /// It comes from a step that asks who the visitor is.
    is_late: bool,
    /// How long the values in it are, if it does not show that itself.
    lengths: Vec<u8>,
}

/// The address of an application while it is filled in.
#[derive(Default)]
struct Lead {
    address: Vec<u8>,
    /// What comes now belongs to the path.
    has_path: bool,
    /// All of it so far comes from the request, with a path of its own.
    is_ended: bool,
    is_away: bool,
}

impl Lead {
    /// Looks at what has come behind `from`. `is_ours`: the configuration says it.
    fn goes_on(&mut self, from: usize, is_ours: bool) {
        let (before, new) = self.address.split_at(from);
        let Some(&first) = new.first().filter(|_| !self.has_path) else { return };
        let ends = |c: &u8| matches!(c, b'/' | b'?');
        let is_socket = self.address.starts_with(b"unix:");
        let before = if is_socket { before } else { without_scheme(before) };
        if is_ours {
            self.is_away |= self.is_ended && !ends(&first);
            self.has_path = !is_socket && (self.is_ended || without_scheme(&self.address).iter().any(ends));
        } else if str::from_utf8(before).is_ok_and(config::led::is_whole) {
            self.is_away |= !ends(&first);
            self.has_path = true;
        } else if is_socket {
            self.is_away |= new.iter().any(|c| matches!(c, b'/' | 0));
        } else if before.is_empty() {
            self.is_ended = without_scheme(new).iter().any(ends);
        } else if ends(&first) {
            self.has_path = true;
        } else {
            self.is_away |= !self.is_ended && new.iter().any(ends);
        }
    }
}

/// An address without its scheme.
fn without_scheme(address: &[u8]) -> &[u8] {
    [&b"http://"[..], b"https://"].iter().find_map(|&scheme| address.strip_prefix(scheme)).unwrap_or(address)
}

/// How an application has answered.
#[derive(Default)]
pub struct Reply {
    pub member: Option<Rc<Member>>,
    pub status: u16,
    /// In thousandths of a second: to the connection, to the head, and to the end.
    pub connected: u64,
    pub head: u64,
    pub whole: u64,
    pub size: u64,
    /// Its header lines, if somebody wants to know them.
    pub lines: Vec<u8>,
    /// When it had the request, if answers are counted.
    pub since: Option<Instant>,
    /// When it was done, if that was before the visitor had all of it.
    pub ended: Option<u64>,
}

/// What a rule asks a visitor for.
#[derive(Debug, Clone, Copy)]
pub enum Door {
    Signature,
    Password,
    Token,
    SignIn,
    /// The word of somebody else.
    Word,
}

/// Where the rules stand that ask a visitor for something, each if there is one.
pub type Doors = [Option<At>; 5];

pub fn doors(settings: &Settings) -> Doors {
    let lines = &settings.lines;
    [
        settings.signed.as_ref().and(lines.signed),
        settings.login.as_ref().and(lines.login),
        settings.token.as_ref().map(|token| token.at),
        settings.sign_in.as_ref().map(|rule| rule.at),
        settings.ask.as_ref().and(lines.ask),
    ]
}

/// What a block does once other rules have let a request pass.
pub enum AtHand<'s> {
    /// It sends this file.
    File(Rc<Entry>),
    /// This answers, for the path that it has found.
    Answer(&'s Answer),
}

/// The path where a request is, and what comes with it.
pub struct Place {
    path: Option<Vec<u8>>,
    query: Option<Vec<u8>>,
    is_rewritten: bool,
    is_inside: bool,
    is_elsewhere: bool,
    is_known_script: bool,
    is_reread: bool,
}

/// What a request has only in some sites.
pub struct Rare<'s> {
    /// The cases of the site at the paths that it has got to since, if they differ from the first one.
    pub site_cases: Vec<usize>,
    /// Blocks whose rules are asked as well before there is an answer, and the block that answers then.
    pub rules: Vec<&'s Area>,
    pub behind: Option<&'s Area>,
    /// What that one has found.
    pub at_hand: Option<AtHand<'s>>,
    /// The settings of those that had nothing against it. Their limits count as well.
    pub passed: Vec<&'s Settings>,
    /// The spelling that is judged now, if the server has added the slash at its end.
    pub added: Option<Vec<u8>>,
    /// The rules that have judged this visitor already.
    pub judged: Doors,
    /// Those of the block that has failed, once the request gets the page for the error.
    pub failed: Doors,
    /// Who has signed in at the provider of `login with`.
    pub signed_in: Option<::signin::Session>,
    /// What an application said about a file or another answer that it has led to. Only good answers get these lines.
    pub led_with: Option<Vec<u8>>,
    /// It asks for a part of a page.
    pub within: Option<Within>,
    /// The method of a visitor who wants a page out of the cache, and whether they come over TLS.
    pub stands_for: Option<(&'static [u8], bool)>,
    /// What services have said about it, in a site with steps that ask who the visitor is.
    told: Vec<(usize, Slot)>,
}

impl Empty for Rare<'_> {
    const EMPTY: Self = Self {
        site_cases: Vec::new(),
        rules: Vec::new(),
        behind: None,
        at_hand: None,
        passed: Vec::new(),
        added: None,
        judged: [None; 5],
        failed: [None; 5],
        signed_in: None,
        led_with: None,
        within: None,
        stands_for: None,
        told: Vec::new(),
    };

    fn empty<'a>() -> &'a Self
    where
        Self: 'a,
    {
        const { &<Rare<'static> as Empty>::EMPTY }
    }
}

pub struct Known<'s> {
    pub setup: &'s Rc<Setup>,
    pub visitor: &'s Visitor,
    pub site: &'s Site,
    pub area: &'s Area,
    pub rare: Seldom<Rare<'s>>,
    /// Which case of the block holds, by the conditions that were met so far.
    pub case: usize,
    /// The same for the site, whose conditions count in all its blocks.
    pub site_case: usize,
    /// A response selected by a step, waiting for the access checks.
    pub pending: Option<Box<crate::route::Pending<'s>>>,
    /// Whom `client` was believed from, as a number of `Ready`.
    pub trust: usize,
    /// The head as it came, with the empty line at its end, and where its lines are.
    pub head: Bytes,
    places: Places,
    /// The marks of the names of its headers.
    names: u64,
    method: usize,
    /// How long the target is, and its path.
    target: usize,
    path_length: usize,
    /// The path if it is not simply that of the target, and the query if a step has changed it.
    path: Option<Vec<u8>>,
    pub query: Option<Vec<u8>>,
    /// A step has changed the path, so the application gets the new one.
    pub is_rewritten: bool,
    /// The path is one that a program has named in a header. It is judged as if the visitor had asked for it.
    is_goal: bool,
    /// The methods that the visitor names beside the own one of the request, in capital letters, where rules go by the method.
    named_methods: OnceCell<Vec<Vec<u8>>>,
    /// It is judged as if it had the first of them.
    is_named: bool,
    /// How an application may read the cookies, for the block whose list lies there.
    cookies_read: Cell<(*const Asked, Reading)>,
    /// The same, and nothing else may change it any more.
    pub is_final: bool,
    /// The method is GET, whatever the visitor has sent.
    pub gets: bool,
    /// How often it was sent to another path.
    pub turns: u8,
    /// How often its path has changed.
    pub moves: u32,
    /// An error, an application or a condition has led it here, so its address alone does not say what the answer is.
    pub is_led: bool,
    /// The name of the block, if it is one that others call by its name.
    pub block: &'s str,
    /// The path was not chosen by the visitor.
    pub is_inside: bool,
    /// The path has changed since the conditions of the site were looked at.
    pub is_elsewhere: bool,
    /// For the limits that count only bad ends.
    pub attempts: Vec<Attempt<'s>>,
    /// The rules for the script have been looked for, although something follows its name in the path.
    pub is_known_script: bool,
    /// The rules for other spellings of the path have been looked for.
    pub is_reread: bool,
    /// The paths from which the configuration has sent the request on, if a program may go by one of them in another way than the rules.
    pub left: Vec<Vec<u8>>,
    /// The answer is the page for an error, and this is its status.
    pub is_page: bool,
    /// The configuration names this page, so nothing in its path comes from the visitor.
    pub is_fixed_page: bool,
    pub page_status: Option<u16>,
    /// Whether the page for an error does without the rules of the block that has failed, and whether it does without one that has judged nobody yet.
    pub is_lenient: bool,
    pub is_let_in: bool,
    /// They are over a limit, so no password is checked any more.
    pub is_over: bool,
    pub client: SocketAddr,
    /// Whether they have TLS up to the server in front, if that one is trusted and says it.
    pub front_tls: Option<bool>,
    /// The request is one of this server, beside that of a visitor, and what it says is true.
    pub is_own: bool,
    /// What the last pattern has found.
    groups: RefCell<Groups>,
    slots: Vec<Option<Slot>>,
    /// The same for names that only a table knows, which is asked while a text is written.
    by_maps: RefCell<Vec<(usize, Slot)>>,
    pub user: Vec<u8>,
    id: Cell<u128>,
    /// When it began, in thousandths of a second.
    pub began: u64,
    /// Bytes of its body.
    pub body: u64,
    /// The answer: its number, its bytes and those of its head, and its header lines if somebody wants to know them.
    pub status: u16,
    pub sent: u64,
    pub sent_head: u64,
    pub answer_lines: Vec<u8>,
    /// Header lines that belong to the answer, whoever gives it.
    pub extra: Vec<u8>,
    pub reply: Reply,
    /// It is a request of the server's own that goes out beside that of a visitor, who has been let in already or is asked about.
    pub is_beside: bool,
    /// It is a copy of a request, for a second application. No visitor waits for its answer.
    pub is_copy: bool,
    /// The rules of the firewall that have read it, what they took it for, and whether they only watch.
    pub read_by: Option<(usize, Purpose, bool)>,
    /// They have refused it. No application gets it any more, not even for the page about that.
    pub is_refused: bool,
    /// Who has to say first whether it may pass, and who has said so already.
    pub question: Option<&'s Ask>,
    pub agreed: Option<&'s Ask>,
    /// Cookies that it has for the visitor, whatever the answer is.
    pub cookies: Vec<u8>,
    /// The line with the cookie that says which application the visitor stays with, if they need a new one.
    pub place: Vec<u8>,
    /// It wants a page out of the cache, and may do so.
    pub purge: Option<&'s Purge>,
    /// Who gets a copy of it, and whether they have it already.
    pub copies: &'s [CopyTo],
    pub is_copied: bool,
    /// What the store of pages has done for it, in the words that nginx uses, and the number of that store.
    pub cache: &'static str,
    pub store: usize,
    /// The answer goes on for as long as both sides want.
    pub is_endless: bool,
    /// What came of the last look at the signature of its link, and what was asked for.
    signed: Cell<Option<(&'s Signed, &'static [u8])>>,
    /// What the check of the token has found.
    token: RefCell<Option<Rc<Checked<'s>>>>,
    /// What the check of the name and the password has found.
    pub login: crate::login::Found<'s>,
    depth: Cell<u8>,
    /// Why it was refused, if it was.
    pub why: Option<Box<Why>>,
    /// Where it has set out, in a site with steps that ask who the visitor is.
    start: Option<Box<again::Start<'s>>>,
}

/// With these a visitor asks for a part, or only for something that is new.
pub const CONDITIONS: [&str; 6] = ["range", "if-range", "if-none-match", "if-modified-since", "if-match", "if-unmodified-since"];

pub fn is_condition(name: &str) -> bool {
    CONDITIONS.iter().any(|condition| condition.eq_ignore_ascii_case(name))
}

const CONDITION_MARKS: u64 = marks(&CONDITIONS);

/// With these a visitor chooses the method that the application carries out. That is fine as long as nobody else gets the answer, and as long as no rule
/// goes by the method.
pub const OTHER_METHODS: [&str; 3] = ["x-http-method-override", "x-http-method", "x-method-override"];

const METHOD_MARKS: u64 = marks(&OTHER_METHODS);

const fn marks(names: &[&str]) -> u64 {
    let (mut marks, mut n) = (0, 0);
    while n < names.len() {
        marks |= http::mark(names[n].as_bytes());
        n += 1;
    }
    marks
}

/// What a field of the query says about the method. Programs decode its name as well, and PHP takes a dot or a space in it for an underscore.
fn method_field(field: &[u8]) -> Option<Vec<u8>> {
    let end = field.iter().position(|&c| c == b'=')?;
    let (mut name, mut value) = (Vec::new(), Vec::new());
    url_decode(&field[..end], &mut name);
    let is_it = name.trim_ascii_start().iter().map(|&c| if c == b'.' || c == b' ' { b'_' } else { c }).eq(b"_method".iter().copied());
    url_decode(&field[end + 1..], &mut value);
    is_it.then_some(value)
}

/// The path with the bytes that `%XX` stands for. Nothing if one of them is not written out.
fn decoded(path: &[u8]) -> Option<Vec<u8>> {
    let mut decoded = Vec::with_capacity(path.len());
    let mut rest = path;
    while let [first, after @ ..] = rest {
        rest = after;
        decoded.push(if *first == b'%' {
            let [high, low, after @ ..] = after else { return None };
            rest = after;
            let digit = |c: &u8| char::from(*c).to_digit(16);
            (digit(high)? * 16 + digit(low)?) as u8
        } else {
            *first
        });
    }
    Some(decoded)
}

/// Whether a part of the path is `..`, also if it is written with `%XX`.
pub fn climbs(path: &[u8]) -> bool {
    decoded(path).is_some_and(|path| path.split(|&c| c == b'/').any(|part| part == b".."))
}

/// The path without `//`, `/./`, `/../` and `%XX`. The inner one is nothing if it was like that. Nothing at all: it leads out of the
/// site, or has something in it that no path may have.
pub fn clean(path: &[u8]) -> Option<Option<Vec<u8>>> {
    let odd = |pair: &[u8]| pair[0] == b'/' && matches!(pair[1], b'/' | b'.');
    if !path.contains(&b'%') && !path.windows(2).any(odd) {
        return Some(None);
    }
    let decoded = decoded(path)?;
    if decoded.contains(&0) {
        return None;
    }
    let mut out = Vec::with_capacity(decoded.len());
    let mut is_folder = false;
    for part in decoded.split(|&c| c == b'/').skip(1) {
        is_folder = matches!(part, b"" | b"." | b"..");
        match part {
            b"" | b"." => {}
            b".." => out.truncate(out.iter().rposition(|&c| c == b'/')?),
            _ => {
                out.push(b'/');
                out.extend_from_slice(part);
            }
        }
    }
    if is_folder || out.is_empty() {
        out.push(b'/');
    }
    Some(Some(out))
}

/// What follows in the path of a file behind the part that its block has named. Nothing after a block like `/img*` whose name goes on with a
/// dot: `/img../x` would lead out of the folder, and `/img.git` to what is hidden in it.
pub fn behind(path: &[u8], skip: usize) -> Option<&[u8]> {
    let rest = path.get(skip..).unwrap_or_default();
    (!rest.starts_with(b".")).then_some(rest)
}

/// Writes a path so that it can stand in a request or a header.
pub fn encode(path: &[u8], out: &mut Vec<u8>) {
    for &c in path {
        if c <= b' ' || c >= 0x7f || matches!(c, b'%' | b'?' | b'#' | b'"' | b'<' | b'>' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}') {
            let digit = |n: u8| b"0123456789ABCDEF"[usize::from(n)];
            out.extend_from_slice(&[b'%', digit(c >> 4), digit(c & 15)]);
        } else {
            out.push(c);
        }
    }
}

/// The same for what a decoded path has written into an address from this place on. In a query, two more signs would mean something else.
fn escape(out: &mut Vec<u8>, from: usize, is_query: bool) {
    for c in out.split_off(from) {
        match c {
            b'&' if is_query => out.extend_from_slice(b"%26"),
            b'+' if is_query => out.extend_from_slice(b"%2B"),
            c => encode(&[c], out),
        }
    }
}

/// Takes care that nothing in an address can end its line. All else in it stays as it is.
pub fn keep_in_line(address: &mut Vec<u8>, from: usize) {
    let is_odd = |c: u8| c <= b' ' || c >= 0x7f;
    if address[from..].iter().any(|&c| is_odd(c)) {
        for c in address.split_off(from) {
            if is_odd(c) { encode(&[c], address) } else { address.push(c) }
        }
    }
}

fn join<'a>(all: impl Iterator<Item = &'a [u8]>, between: &[u8], out: &mut Vec<u8>) {
    for (n, one) in all.enumerate() {
        if n > 0 {
            out.extend_from_slice(between);
        }
        out.extend_from_slice(one);
    }
}

fn between(name: &str) -> &'static [u8] {
    if name == "cookie" { b"; " } else { b", " }
}

/// The host without its port.
pub fn bare(name: &[u8]) -> &[u8] {
    let end = if name.first() == Some(&b'[') {
        name.iter().position(|&c| c == b']').map(|at| at + 1)
    } else {
        name.iter().position(|&c| c == b':')
    };
    let name = &name[..end.unwrap_or(name.len())];
    name.strip_suffix(b".").unwrap_or(name)
}

/// The port behind a host, if there is one.
pub fn port(name: &[u8]) -> Option<u16> {
    let digits = name.rsplit(|&c| c == b':').next().filter(|digits| digits.len() < name.len())?;
    std::str::from_utf8(digits).ok()?.parse().ok()
}

/// The same in small letters.
pub fn host(name: &[u8]) -> Vec<u8> {
    bare(name).to_ascii_lowercase()
}

/// Limits shared by the whole page, including parts that ask for other parts.
pub struct Parts {
    /// So many more parts may be fetched for this visitor.
    pub left: Cell<u32>,
    /// Tasks fetching a part or waiting to do so, in order of arrival.
    pub order: RefCell<VecDeque<u32>>,
}

/// What a part of a page knows of the pages around it.
#[derive(Clone)]
pub struct Within {
    /// So many pages are around it.
    pub deep: u8,
    pub parts: Rc<Parts>,
    /// A local file shares its variables with the page even when its output is captured.
    pub variables: Option<Rc<RefCell<includes::Variables>>>,
}

/// What a request that goes out beside another one knows from it.
pub struct Carried {
    client: SocketAddr,
    front_tls: Option<bool>,
    trust: usize,
    site_case: usize,
    began: u64,
    id: u128,
    slots: Vec<Option<Slot>>,
    user: Vec<u8>,
    signed_in: Option<::signin::Session>,
    path: Option<Vec<u8>>,
    query: Option<Vec<u8>>,
    is_rewritten: bool,
    is_final: bool,
    read_by: Option<(usize, Purpose, bool)>,
    is_refused: bool,
    told: Vec<(usize, Slot)>,
}

impl<'s> Known<'s> {
    /// The headers of the visitor that the application does not get. `is_for_all`: it is asked for a page that others may get too.
    pub fn replaced(&self, is_for_all: bool) -> &'s http::Names {
        let ready = self.setup.ready(self.area);
        match is_for_all {
            true => &ready.replaced_for_all,
            false if self.is_own || self.is_from_front() => &ready.replaced_from_front,
            false => &ready.replaced,
        }
    }

    /// Whether a server in front that is trusted has sent this request.
    pub fn is_from_front(&self) -> bool {
        let settings = &self.area.settings;
        let holds = |address| settings.trust.iter().any(|net| net.holds(address));
        settings.trust_header.is_some() && holds(self.visitor.origin(settings.trust_front.as_ref()).ip())
    }

    /// What a request beside this one has to know.
    pub fn carried(&self) -> Carried {
        Carried {
            client: self.client,
            front_tls: self.front_tls,
            trust: self.trust,
            site_case: self.site_case,
            began: self.began,
            id: self.id(),
            slots: self.slots.clone(),
            user: self.user.clone(),
            signed_in: self.rare.signed_in.clone(),
            path: self.path.clone(),
            query: self.query.clone(),
            is_rewritten: self.is_rewritten,
            is_final: self.is_final,
            read_by: self.read_by,
            is_refused: self.is_refused,
            told: self.rare.told.clone(),
        }
    }

    /// Makes this the request that goes out beside another one.
    pub fn carry_on(&mut self, from: Carried) {
        (self.is_beside, self.is_inside) = (true, true);
        (self.trust, self.site_case, self.front_tls) = (from.trust, from.site_case, from.front_tls);
        (self.client, self.began, self.slots, self.user) = (from.client, from.began, from.slots, from.user);
        (self.path, self.query, self.is_rewritten, self.is_final) = (from.path, from.query, from.is_rewritten, from.is_final);
        (self.read_by, self.is_refused) = (from.read_by, from.is_refused);
        if (&from.signed_in, &from.told) != (&self.rare.signed_in, &self.rare.told) {
            let rare = self.rare.own();
            (rare.signed_in, rare.told) = (from.signed_in, from.told);
        }
        self.slots.iter_mut().flatten().for_each(|slot| slot.is_told = false);
        self.id.set(from.id);
    }

    /// Takes over the values that were set for a request beside this one.
    pub fn learn(&mut self, beside: &mut Self) {
        mem::swap(&mut self.slots, &mut beside.slots);
        if self.site.asks_who {
            let is_new = |&slot: &usize| self.slots.get(slot) != beside.slots.get(slot);
            (0..self.slots.len()).filter(is_new).collect::<Vec<_>>().into_iter().for_each(|slot| self.keep_said(slot));
        }
    }

    /// A request of which nothing can be read.
    pub fn nothing(setup: &'s Rc<Setup>, visitor: &'s Visitor, site: &'s Site) -> Self {
        let mut head = Bytes::new();
        head.extend_from_slice(b"  \r\n\r\n");
        Self {
            setup,
            visitor,
            site,
            area: &site.area,
            rare: Seldom::EMPTY,
            case: 0,
            site_case: 0,
            pending: None,
            trust: setup.ready(&site.area).trust,
            head,
            places: Places::nothing(4),
            names: 0,
            method: 0,
            target: 0,
            path_length: 0,
            path: None,
            query: None,
            is_rewritten: false,
            is_goal: false,
            named_methods: OnceCell::new(),
            is_named: false,
            cookies_read: Cell::new((std::ptr::null(), Reading::Same)),
            is_final: false,
            gets: false,
            turns: 0,
            moves: 0,
            is_led: false,
            block: "",
            is_inside: false,
            is_elsewhere: false,
            attempts: Vec::new(),
            is_known_script: false,
            is_reread: false,
            left: Vec::new(),
            is_page: false,
            is_fixed_page: false,
            page_status: None,
            is_lenient: false,
            is_let_in: false,
            is_over: false,
            client: visitor.origin(site.area.settings.trust_front.as_ref()),
            front_tls: None,
            is_own: false,
            groups: RefCell::default(),
            by_maps: RefCell::default(),
            slots: if setup.config().slots.is_empty() { Vec::new() } else { vec![None; setup.config().slots.len()] },
            user: Vec::new(),
            id: Cell::new(0),
            began: here().now(),
            body: 0,
            status: 0,
            sent: 0,
            sent_head: 0,
            answer_lines: Vec::new(),
            extra: Vec::new(),
            reply: Reply::default(),
            is_beside: false,
            is_copy: false,
            read_by: None,
            is_refused: false,
            question: None,
            agreed: None,
            cookies: Vec::new(),
            place: Vec::new(),
            purge: None,
            copies: &[],
            is_copied: false,
            cache: "",
            store: 0,
            is_endless: false,
            signed: Cell::new(None),
            token: RefCell::default(),
            login: None,
            depth: Cell::new(0),
            why: None,
            start: None,
        }
    }

    /// Returns whether the path is one. It must not lead out of the site.
    pub fn read(&mut self, r: &http::Request) -> bool {
        r.copy(&mut self.head, &mut self.places);
        self.names = r.names();
        self.path_length = r.target.iter().position(|&c| c == b'?').unwrap_or(r.target.len());
        (self.method, self.target) = (r.method.len(), r.target.len());
        let path = clean(&r.target[..self.path_length]);
        path.map(|path| self.path = path).is_some()
    }

    pub fn is_safe(&self) -> bool {
        matches!(self.method(), b"GET" | b"HEAD" | b"OPTIONS")
    }

    pub fn is_head(&self) -> bool {
        self.head[..self.method] == b"HEAD"[..]
    }

    /// Whether the visitor uses https: with TLS up to here, or as a trusted server in front says. The application and the key of the cache
    /// have to get the same answer. What belongs to the connection, such as a certificate, stands in `visitor.secure`.
    pub fn is_secure(&self) -> bool {
        let is_so = || self.front_tls.unwrap_or(self.visitor.secure.is_some());
        self.rare.stands_for.map_or_else(is_so, |(_, is_secure)| is_secure)
    }

    /// The answer begins, so its status is known, unless the rules still refuse what follows.
    pub fn begin_answer(&mut self) {
        let status = self.status;
        self.attempts.retain_mut(|attempt| !attempt.begins_badly(status));
    }

    /// The last status of the answer is known, and with it which attempts were bad.
    pub fn end_attempts(&mut self) {
        let status = self.status;
        self.attempts.drain(..).for_each(|attempt| attempt.end_with(status));
    }

    /// Whether its method takes a page out of the cache, from an address that may do so. No application sees it.
    pub fn is_purge(&self) -> bool {
        self.purge.is_some_and(|purge| !purge.from.is_empty()) && self.method() == b"PURGE"
    }

    pub fn method(&self) -> &[u8] {
        if self.gets && !self.is_head() { b"GET" } else { &self.head[..self.method] }
    }

    /// The method that the visitor has sent, whatever has become of it.
    pub fn sent(&self) -> &[u8] {
        &self.head[..self.method]
    }

    /// The visitor has asked for something that may change what is there.
    pub fn sends(&self) -> bool {
        !matches!(self.sent(), b"" | b"GET" | b"HEAD")
    }

    /// The visitor wants the whole, whatever has become of it.
    pub fn is_plain(&self) -> bool {
        self.names & CONDITION_MARKS == 0 || CONDITIONS.iter().all(|name| self.header(name.as_bytes()).next().is_none())
    }

    /// All header lines, and the empty one at the end.
    pub fn lines(&self) -> &[u8] {
        &self.head[self.places.first()..]
    }

    /// The path and the query as the visitor has sent them.
    pub fn target(&self) -> &[u8] {
        &self.head[self.method + 1..][..self.target]
    }

    /// The path as the visitor has asked for it, whatever has become of it since.
    pub fn asked_path(&self) -> &[u8] {
        &self.target()[..self.path_length]
    }

    /// What a log says about the request. The query may hold secrets, so it is left out.
    pub fn asked(&self) -> Vec<u8> {
        let mut asked = [self.method(), b" "].concat();
        self.value(&Value::Host, &mut asked);
        asked.extend(self.target().iter().take_while(|&&c| c != b'?'));
        asked
    }

    /// What a message for programs says about the request, each a value of its own.
    pub fn about<'a>(&self, place: &'a mut Vec<Vec<u8>>) -> [(&'static str, &'a [u8]); 3] {
        let mut host = Vec::new();
        self.value(&Value::Host, &mut host);
        let request = [self.method(), b" ", self.asked_path()].concat();
        *place = vec![self.client.ip().to_string().into_bytes(), host, request];
        [("client", &place[0]), ("site", &place[1]), ("request", &place[2])]
    }

    /// Writes where the request went: the host, the method and the path as the visitor has sent them, each a word of its own.
    /// The query may hold secrets, so it is left out.
    pub fn write_place(&self, out: &mut Vec<u8>) {
        let mut host = Vec::new();
        self.value(&Value::Host, &mut host);
        for word in [&host[..], &self.head[..self.method], self.asked_path()] {
            out.push(b' ');
            crate::log::word(word, out);
        }
    }

    pub fn path(&self) -> &[u8] {
        self.path.as_deref().unwrap_or_else(|| &self.target()[..self.path_length])
    }

    /// What follows the question mark, if there is one.
    pub fn query(&self) -> Option<&[u8]> {
        if let Some(query) = &self.query {
            return Some(query).filter(|query| !query.is_empty()).map(|query| &query[..]);
        }
        self.target().get(self.path_length + 1..)
    }

    pub fn place(&self) -> Place {
        Place {
            path: self.path.clone(),
            query: self.query.clone(),
            is_rewritten: self.is_rewritten,
            is_inside: self.is_inside,
            is_elsewhere: self.is_elsewhere,
            is_known_script: self.is_known_script,
            is_reread: self.is_reread,
        }
    }

    /// Puts the request to another place. Returns where it was.
    pub fn move_to(&mut self, place: Place) -> Place {
        let before = self.place();
        (self.path, self.query, self.is_rewritten, self.is_inside) = (place.path, place.query, place.is_rewritten, place.is_inside);
        (self.is_elsewhere, self.is_known_script, self.is_reread) = (place.is_elsewhere, place.is_known_script, place.is_reread);
        before
    }

    /// Notes the path before the configuration sends the request on to another one. The program that gets it then may still go by this one.
    pub fn leave(&mut self) {
        if self.site.readings.is_some() && !self.left.iter().any(|left| left == self.path()) {
            self.left.push(self.path().to_vec());
        }
    }

    /// Notes which spelling is judged now, if the server has added the slash at its end.
    pub fn set_added(&mut self, path: Option<Vec<u8>>) {
        if path.is_some() || self.rare.added.is_some() {
            self.rare.own().added = path;
        }
    }

    /// Goes on with another path. Without a query of its own, the old one stays.
    pub fn go_to(&mut self, path: Vec<u8>, query: Option<Vec<u8>>) {
        self.path = Some(path);
        self.moves += 1;
        if query.is_some() {
            self.query = query;
        }
        (self.is_rewritten, self.is_inside, self.is_known_script, self.is_reread) = (true, true, false, false);
        // nginx looks at the lines of a server again only if a request is sent on inside, see `route::go`.
        self.is_elsewhere = !self.site.area.settings.like_nginx;
    }

    /// Does something as if the request were for another path.
    pub fn with_path<T>(&mut self, path: Vec<u8>, work: impl FnOnce(&mut Self) -> T) -> T {
        let own = self.path.replace(path);
        let result = work(self);
        self.path = own;
        result
    }

    /// Does something as if the visitor had asked for what a program has named in a header.
    pub fn with_goal<T>(&mut self, work: impl FnOnce(&mut Self) -> T) -> T {
        self.is_goal = true;
        let result = work(self);
        self.is_goal = false;
        result
    }

    /// Does something as if the request had the method that the visitor names in it for the application.
    pub fn with_named<T>(&mut self, work: impl FnOnce(&mut Self) -> T) -> T {
        let before = self.by_maps.take();
        self.is_named = true;
        let result = work(self);
        self.is_named = false;
        self.by_maps = before.into();
        result
    }

    /// The methods that the visitor names for the application beside the own one of the request, if they count for the rules here.
    pub fn named_methods(&self) -> &[Vec<u8>] {
        self.named_methods.get_or_init(|| {
            let is_meant = match self.site.by_method {
                ByMethod::No => false,
                ByMethod::Reading => matches!(self.sent(), b"GET" | b"HEAD" | b"OPTIONS"),
                ByMethod::Always => true,
            };
            let mut names: Vec<Vec<u8>> = Vec::new();
            if is_meant {
                let mut note = |name: &[u8]| {
                    let name = name.trim_ascii().to_ascii_uppercase();
                    if !name.is_empty() && name != self.sent() && !names.contains(&name) {
                        names.push(name);
                    }
                };
                self.other_methods().for_each(|line| line.split(|&c| c == b',').for_each(&mut note));
                let query = self.target().splitn(2, |&c| c == b'?').nth(1).unwrap_or_default();
                query.split(|c| b"&;".contains(c)).filter_map(method_field).for_each(|name| note(&name));
            }
            names
        })
    }

    /// The headers with which the visitor names another method for the application. Where names with an underscore may pass, programs take them for the
    /// same ones, and so do the marks.
    fn other_methods(&self) -> impl Iterator<Item = &[u8]> {
        let is_there = self.names & METHOD_MARKS != 0;
        let is_same = |(&one, &other): (&u8, &u8)| one.to_ascii_lowercase() == other || one == b'_' && other == b'-';
        let is_one = move |name: &[u8]| {
            OTHER_METHODS.iter().any(|other| name.len() == other.len() && name.iter().zip(other.as_bytes()).all(is_same))
        };
        let lines = if is_there { self.lines() } else { &[] };
        http::lines(lines).filter(move |(name, _)| is_one(name)).map(|(_, value)| value)
    }

    /// Whether the application may take this request for one that does more than read. What it answers is for nobody else then.
    pub fn may_do_more(&self) -> bool {
        matches!(self.method(), b"GET" | b"HEAD") && self.other_methods().next().is_some()
    }

    /// The method that the conditions go by.
    fn judged_method(&self) -> &[u8] {
        match (self.named_methods.get().and_then(|names| names.first()), self.rare.stands_for) {
            (Some(name), _) if self.is_named => name,
            (_, Some((method, _))) => method,
            _ => self.method(),
        }
    }

    /// Fills in where a request goes on: its path, and its query if it has one. What comes out of the path of the visitor is decoded, so
    /// a question mark in it belongs to a name and begins nothing. `own` is the pattern that has just found its parts in the path. In a link for the
    /// visitor, and in a query, such signs are escaped.
    pub fn way(&self, text: &Text, own: Option<&Pattern>, is_link: bool) -> (Vec<u8>, Option<Vec<u8>>) {
        let (mut out, mut query) = (Vec::new(), None);
        for piece in &text.0 {
            let from = out.len();
            let (is_decoded, is_group) = match piece {
                Piece::Fixed(text) => {
                    out.extend_from_slice(text.as_bytes());
                    (false, false)
                }
                Piece::Value(value) => {
                    self.value(value, &mut out);
                    let is_group = matches!(value, Value::Group(_));
                    (is_group || self.is_of_path(value), is_group)
                }
            };
            if !is_decoded {
                query = query.or_else(|| Some(from + out[from..].iter().position(|&c| c == b'?')?));
            } else if is_link || query.is_some() && (own.is_some() && is_group || !self.area.settings.like_nginx) {
                escape(&mut out, from, query.is_some());
            }
        }
        let query = query.map(|at| out.split_off(at).split_off(1));
        (out, query)
    }

    /// The path of what was found for the one that was asked for.
    pub fn find_at(&mut self, path: Vec<u8>) {
        if path != self.path() {
            self.path = Some(path);
        }
    }

    pub fn header<'a>(&'a self, name: &'a [u8]) -> impl Iterator<Item = &'a [u8]> {
        // Most of the names that are asked for are not there.
        let is_there = self.names & http::mark(name) != 0;
        self.places.lines(&self.head).take_while(move |_| is_there).filter_map(move |line| http::value(line, name))
    }

    /// A field that may occur only once.
    pub fn single_header<'a>(&'a self, name: &'a [u8]) -> Option<&'a [u8]> {
        let mut values = self.header(name);
        let value = values.next()?;
        values.next().is_none().then_some(value)
    }

    /// Does something as if no line and no pattern had given a value to a name yet. What they have given counts again afterwards.
    pub fn afresh<T>(&mut self, work: impl FnOnce(&mut Self) -> T) -> T {
        let mut nothing = vec![None; self.slots.len()];
        self.rare.told.iter().for_each(|(slot, said)| nothing[*slot] = Some(said.clone()));
        let before = (mem::replace(&mut self.slots, nothing), self.groups.take(), self.by_maps.take());
        let result = work(self);
        self.slots = before.0;
        (self.groups, self.by_maps) = (before.1.into(), before.2.into());
        result
    }

    /// Gives a name what a service has said.
    pub fn set(&mut self, slot: usize, text: Vec<u8>) {
        if let Some(place) = self.slots.get_mut(slot) {
            *place = Some(Slot { text, ..Slot::default() });
            self.keep_said(slot);
        }
    }

    /// The same with a text of the configuration.
    pub fn set_to(&mut self, slot: usize, text: &Text) {
        let (is_of_path, is_ours, led) = (self.is_path(text), self.is_ours(text), self.lead(text));
        let lengths = self.lengths_in(text);
        self.put(slot, Slot { text: led.address, is_of_path, is_ours, leads_away: led.is_away, lengths, ..Slot::default() });
    }

    fn put(&mut self, slot: usize, new: Slot) {
        let is_late = self.is_doing_late();
        if self.may_put(slot)
            && let Some(place) = self.slots.get_mut(slot)
        {
            *place = Some(Slot { is_late, ..new });
        }
    }

    /// Whether a text is nothing but the path of the visitor, or a part of it.
    pub fn is_path(&self, text: &Text) -> bool {
        matches!(&text.0[..], [Piece::Value(value)] if self.is_of_path(value))
    }

    fn is_of_path(&self, value: &Value) -> bool {
        match value {
            Value::Path => true,
            Value::Group(_) => self.groups.borrow().is_of_path,
            Value::Slot(number) => match self.slots.get(*number) {
                Some(Some(slot)) => slot.is_of_path,
                _ => self.by_maps.borrow().iter().any(|(slot, found)| slot == number && found.is_of_path),
            },
            _ => false,
        }
    }

    /// Whether the configuration says all of a text, and nothing in it comes with a request.
    fn is_ours(&self, text: &Text) -> bool {
        text.values().all(|value| match value {
            // These have been looked at where they belong.
            Value::Root | Value::RealRoot => true,
            Value::Slot(number) => self.slots.get(*number).and_then(Option::as_ref).is_some_and(|slot| slot.is_ours),
            Value::Map(number) => {
                let is_ours = Cell::new(false);
                self.map(*number, &mut (), |known, text, ()| is_ours.set(known.is_ours(text)));
                is_ours.get()
            }
            _ => false,
        })
    }

    /// Whether a pattern fits a value only because of the slash that the server has added to the path.
    pub fn is_about_added(&self, pattern: &Pattern, value: &[u8]) -> bool {
        self.rare.added.as_ref().is_some_and(|path| value.ends_with(path) && is_about_slash(pattern, value))
    }

    /// Whether a pattern fits. If it does, what it has found can be filled in from now on. `is_path`: the value is that of the path.
    pub fn fits(&mut self, pattern: &Pattern, value: &[u8], is_path: bool) -> bool {
        let Some(groups) = Groups::of(pattern, value, is_path) else { return false };
        for (slot, found) in self.named(pattern, &groups) {
            self.put(slot, found);
        }
        self.groups = groups.into();
        true
    }

    /// Does something with what a pattern finds in a value, if it fits. What the pattern of the block has found counts again afterwards.
    pub fn with_found<T>(&self, pattern: &Pattern, value: &[u8], then: impl FnOnce(&Self) -> T) -> Option<T> {
        Some(self.with_groups(pattern, Groups::of(pattern, value, false)?, then))
    }

    fn with_groups<T>(&self, pattern: &Pattern, groups: Groups, then: impl FnOnce(&Self) -> T) -> T {
        for (slot, text) in self.named(pattern, &groups) {
            let mut found = self.by_maps.borrow_mut();
            found.retain(|(known, _)| *known != slot);
            found.push((slot, text));
        }
        let before = self.groups.replace(groups);
        let result = then(self);
        self.groups.replace(before);
        result
    }

    /// What the groups with a name have found, and where it belongs.
    fn named(&self, pattern: &Pattern, groups: &Groups) -> Vec<(usize, Slot)> {
        let slots = &self.setup.config().slots;
        let found = pattern
            .names()
            .iter()
            .filter_map(|(number, name)| Some((slots.iter().position(|slot| slot == name)?, groups.get(*number)?.to_vec())));
        found.map(|(slot, text)| (slot, Slot { text, is_of_path: groups.is_of_path, ..Slot::default() })).collect()
    }

    pub fn fill(&self, text: &Text, out: &mut Vec<u8>) {
        for piece in &text.0 {
            match piece {
                Piece::Fixed(text) => out.extend_from_slice(text.as_bytes()),
                Piece::Value(value) => self.value(value, out),
            }
        }
    }

    pub fn filled(&self, text: &Text) -> Vec<u8> {
        let mut out = Vec::new();
        self.fill(text, &mut out);
        out
    }

    /// The address of an application that values are filled into. Nothing if a value of the request ends its host or its folder, or goes on
    /// with its port: then the client would choose the machine.
    pub fn led(&self, text: &Text) -> Option<Vec<u8>> {
        let led = self.lead(text);
        (!led.is_away).then_some(led.address)
    }

    fn lead(&self, text: &Text) -> Lead {
        let mut lead = Lead::default();
        self.lead_on(text, &mut lead);
        lead
    }

    fn lead_on(&self, text: &Text, lead: &mut Lead) {
        for piece in &text.0 {
            let from = lead.address.len();
            match piece {
                Piece::Fixed(text) => {
                    lead.address.extend_from_slice(text.as_bytes());
                    lead.goes_on(from, true);
                }
                Piece::Value(Value::Map(number)) => self.map(*number, lead, Self::lead_on),
                Piece::Value(value) => {
                    self.value(value, &mut lead.address);
                    let slot = if let Value::Slot(number) = value { self.slots.get(*number).and_then(Option::as_ref) } else { None };
                    lead.is_away |= slot.is_some_and(|slot| slot.leads_away);
                    lead.goes_on(from, slot.is_some_and(|slot| slot.is_ours));
                }
            }
        }
    }

    /// The address of a machine that this text says, if it says one.
    pub fn ip(&self, text: &Text) -> Option<IpAddr> {
        let filled = self.filled(text);
        Some(str::from_utf8(&filled).ok()?.parse::<IpAddr>().ok()?.to_canonical())
    }

    /// Where the visitor finds the connection that an application has signed in.
    pub fn seat(&self) -> Option<Rc<Seat>> {
        self.visitor.seat.get().filter(|seat| seat.visitor == self.client.ip())
    }

    /// Between whom the connection of the visitor is, for an application that learns it with the PROXY protocol.
    pub fn told(&self) -> Told {
        Told { from: self.client, to: self.reached() }
    }

    /// The address that the visitor has asked for, by whom this block believes. nginx has a variable for what was said, whoever it was.
    fn reached(&self) -> SocketAddr {
        let settings = &self.area.settings;
        self.visitor.reached(settings.trust_front.as_ref().filter(|_| !settings.like_nginx))
    }

    /// Fills in an address for a visitor or for an application. What comes out of the path is decoded, so its signs are escaped again:
    /// otherwise a question mark in the name of a file would begin a query.
    pub fn address(&self, text: &Text) -> Vec<u8> {
        let mut out = Vec::new();
        self.fill_address(text, &mut out);
        out
    }

    /// Keeps the visitor on this site. To a browser `//` at the start of an address is another host, and `/\` is too. Only the configuration
    /// may name one like that, never a part of the request or of an answer.
    pub fn stay_here(&self, text: Option<&Text>, address: &mut Vec<u8>) {
        // Browsers leave these signs out before they read an address.
        let second = address.iter().skip(1).find(|c| !matches!(c, b'\t' | b'\r' | b'\n'));
        if address.first() != Some(&b'/') || !matches!(second, Some(b'/' | b'\\')) {
            return;
        }
        let mut start = Vec::new();
        if let Some(text) = text {
            self.fill_start(text, &mut start);
        }
        if !start.starts_with(b"//") {
            address.splice(..0, *b"/.");
        }
    }

    /// What the configuration itself says before the first value.
    fn fill_start(&self, text: &Text, out: &mut Vec<u8>) {
        match text.0.first() {
            Some(Piece::Fixed(text)) => out.extend_from_slice(text.as_bytes()),
            Some(Piece::Value(Value::Map(number))) => self.map(*number, out, Self::fill_start),
            _ => {}
        }
    }

    fn fill_address(&self, text: &Text, out: &mut Vec<u8>) {
        for piece in &text.0 {
            match piece {
                Piece::Fixed(text) => out.extend_from_slice(text.as_bytes()),
                Piece::Value(Value::Map(number)) => self.map(*number, out, Self::fill_address),
                Piece::Value(value) => {
                    let from = out.len();
                    self.value(value, out);
                    if self.is_of_path(value) {
                        let is_query = out[..from].contains(&b'?');
                        escape(out, from, is_query);
                    }
                }
            }
        }
    }

    /// Writes a header, or nothing if its value is empty. Nobody can end the line with what they have sent.
    pub fn header_line(&self, name: &str, value: &Text, out: &mut Vec<u8>) {
        let start = out.len();
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        let from = out.len();
        self.fill(value, out);
        if out.len() == from {
            return out.truncate(start);
        }
        // Nothing in it can end the line. Without a way out of the loop, many are looked at at once.
        if out[from..].iter().fold(false, |is_there, c| is_there | c.is_ascii_control()) {
            out[from..].iter_mut().filter(|c| c.is_ascii_control() && **c != b'\t').for_each(|c| *c = b' ');
        }
        out.extend_from_slice(b"\r\n");
    }

    /// Whether a text is neither empty nor a zero.
    pub fn holds(&self, text: &Text) -> bool {
        let value = self.filled(text);
        !value.is_empty() && value != b"0"
    }

    /// Writes the folder that files are looked for in, without a slash at its end. Writes nothing if its values do not lead to one.
    pub fn folder(&self, folder: &Text, out: &mut Vec<u8>) -> Option<()> {
        let start = out.len();
        let is_fixed = folder.as_fixed().is_some();
        if is_fixed {
            self.fill(folder, out);
        }
        let is_fine = is_fixed || self.write_names(folder, out);
        while out.len() > start && out.last() == Some(&b'/') {
            out.pop();
        }
        // Without any name, it would be everything on this machine.
        if !is_fine || !is_fixed && out.len() == start {
            out.truncate(start);
            return None;
        }
        Some(())
    }

    /// Writes a folder with values in it, most of which visitors choose. Returns whether each of them has named something in there: not the
    /// folder that those of all others lie in, nothing outside of it, and nothing that visitors do not get to see.
    fn write_names(&self, folder: &Text, out: &mut Vec<u8>) -> bool {
        let mut values = Vec::new();
        for piece in &folder.0 {
            let from = out.len();
            match piece {
                Piece::Fixed(text) => out.extend_from_slice(text.as_bytes()),
                Piece::Value(value) => {
                    self.value(value, out);
                    values.push((value, from, out.len()));
                }
            }
        }
        values.into_iter().all(|(value, from, to)| {
            // It may be a part of a name only, and then it may be empty: "/var/www{variant}".
            let begin = out[..from].iter().rposition(|&c| c == b'/').map_or(0, |at| at + 1);
            let end = out[to..].iter().position(|&c| c == b'/').map_or(out.len(), |at| to + at);
            let mut names = out[begin..end].split(|&c| c == b'/');
            // A file of nginx may count on it that nothing is there, as for a site without a subdomain.
            let is_named = self.area.settings.like_nginx || names.clone().any(|name| !name.is_empty());
            let leads_away = names.any(|name| matches!(name, b"." | b".."));
            let written = &out[from..to];
            let mut whole = written.split(|&c| c == b'/').skip(usize::from(begin < from));
            let is_hidden = whole.any(|name| name.first() == Some(&b'.') && name != b".well-known");
            let may_show = |value: &Value| self.setup.ready(self.area).shows_hidden || self.is_ours(&value.clone().into());
            // "anna/private" would be a part of Anna's.
            let is_person = matches!(value, Value::User | Value::Login(_) | Value::Token(_));
            let is_one_name = !written.is_empty() && !written.contains(&b'/');
            is_named && !leads_away && (!is_hidden || may_show(value)) && (is_one_name || !is_person)
        })
    }

    /// Writes the first name of the site as a host: without "https://" and a port. A pattern stays as it is.
    fn write_site(&self, out: &mut Vec<u8>) {
        let name = self.site.names.first().map_or("", |name| name);
        if name.starts_with('~') {
            return out.extend_from_slice(name.as_bytes());
        }
        let start = out.len();
        out.extend_from_slice(bare(name.split_once("://").map_or(name, |(_, name)| name).as_bytes()));
        out[start..].make_ascii_lowercase();
    }

    /// What lies at a place, as far as the links of this block may be followed.
    pub fn look(&self, area: &Area, path: &[u8]) -> Rc<Entry> {
        let (links, is_drive) = (&area.settings.links, area.settings.drive.is_some());
        if *links == Links::Followed {
            return self.setup.look(path, None, is_drive);
        }
        let from = self.links_from(area);
        let found = self.setup.look(path, Some(Rule { links: *links, from: &from }), is_drive);
        if matches!(found.what, What::Link) {
            let path = String::from_utf8_lossy(path);
            let why = match links {
                Links::OfOneOwner => {
                    "leads through a link of another user than its file, and \"links same-owner\" keeps those out. Give both \
                                      to the same user"
                }
                _ => "is a link or lies behind one, and \"links off\" keeps those out. Put the file itself there",
            };
            fault::say(format!("{path} {why}, or write: links on"), self);
        }
        found
    }

    /// The first part of every path of this block, for which its rule about links does not count.
    pub fn links_from(&self, area: &Area) -> Vec<u8> {
        let Settings { links_from, root, .. } = &*area.settings;
        let mut from = Vec::new();
        match (links_from, root) {
            (Some(text), _) => self.fill(text, &mut from),
            (None, Some(folder)) => _ = self.folder(&folder.root, &mut from),
            (None, None) => {}
        }
        from
    }

    /// A listing offers HTML and JSON. Errors also offer plain text, their default.
    pub fn preferred(&self, default: Format) -> Format {
        let (mut html, mut json, mut plain, mut related) = (None, None, None, None);
        let (mut text, mut application, mut any) = (None, None, None);
        let name: &[u8] = if default == Format::Plain { b"application/problem+json" } else { b"application/json" };
        for item in self.header(b"accept").flat_map(|list| http::separate(list, b',')) {
            let mut parts = http::separate(item, b';');
            let kind = parts.next().unwrap_or_default().trim_ascii();
            let weight = match kind {
                b"*/*" => &mut any,
                _ if kind.eq_ignore_ascii_case(b"text/*") => &mut text,
                _ if kind.eq_ignore_ascii_case(b"application/*") => &mut application,
                _ if kind.eq_ignore_ascii_case(b"text/html") => &mut html,
                _ if kind.eq_ignore_ascii_case(b"text/plain") => &mut plain,
                _ if kind.eq_ignore_ascii_case(name) => &mut json,
                _ if kind.last_chunk::<4>().is_some_and(|end| end.eq_ignore_ascii_case(b"json")) => &mut related,
                _ => continue,
            };
            let q = parts.find_map(|part| compress::quality(part.trim_ascii())).unwrap_or(1000);
            *weight = (*weight).max(Some(q));
        }
        // A named type overrides a wildcard, even at zero. For equal weights prefer the more specific request.
        let score = |exact: Option<u16>, group: Option<u16>| match (exact, group) {
            (Some(q), _) => (q, 2),
            (_, Some(q)) => (q, 1),
            _ => (any.unwrap_or(0), 0),
        };
        let html = score(html, text);
        let json = score(json.or(related), application);
        if html.0 == 0 && json.0 == 0 || default == Format::Plain && score(plain, text) >= html.max(json) {
            default
        } else if json > html {
            Format::Json
        } else {
            Format::Html
        }
    }

    /// The file that belongs to a path. Nothing if the block has no folder.
    pub fn file(&self, path: &[u8]) -> Option<Vec<u8>> {
        let folder = self.area.settings.root.as_ref()?;
        let mut out = Vec::with_capacity(64 + path.len());
        self.folder(&folder.root, &mut out)?;
        if folder.is_file {
            return Some(out);
        }
        let plain = path.get(folder.skip..).filter(|rest| folder.is_plain && !rest.starts_with(b"/"));
        if let Some(rest) = plain {
            out.extend_from_slice(rest);
            return Some(out);
        }
        let rest = behind(path, folder.skip)?;
        if !rest.starts_with(b"/") {
            out.push(b'/');
        }
        out.extend_from_slice(rest);
        Some(out)
    }

    /// The script that the path names, and what follows it there.
    pub fn script(&self) -> (Vec<u8>, Vec<u8>) {
        let fcgi = self.area.fcgi();
        let mut found = [Vec::new(), Vec::new()];
        let mut keep = |number: usize, text: &[u8]| {
            if let Some(place) = number.checked_sub(1).and_then(|number| found.get_mut(number)) {
                place.extend_from_slice(text);
            }
        };
        let split = fcgi.and_then(|fcgi| fcgi.split.as_ref());
        if !split.is_some_and(|pattern| pattern.captures(self.path(), &mut keep)) {
            found = [self.path().to_vec(), Vec::new()];
        }
        let [mut script, rest] = found;
        if let Some(index) = fcgi.and_then(|fcgi| fcgi.index.as_ref()).filter(|_| script.last() == Some(&b'/')) {
            self.fill(index, &mut script);
        }
        (script, rest)
    }

    /// A file right in the folder of a block, whatever its path is.
    pub fn inside(&self, area: &Area, path: &[u8]) -> Option<Vec<u8>> {
        let folder = area.settings.root.as_ref().filter(|folder| !folder.is_file)?;
        let mut out = Vec::with_capacity(64 + path.len());
        self.folder(&folder.root, &mut out)?;
        out.extend_from_slice(path);
        Some(out)
    }

    /// The first of them, but an empty one hides no other: the application may read that one.
    pub fn cookie(&self, name: &str) -> Option<&[u8]> {
        let is_there = |value: &&[u8]| !matches!(value, [] | [b'0']);
        self.cookies(name).find(is_there).or_else(|| self.cookies(name).next())
    }

    /// All cookies with this name, or with a `*` at its end all whose names begin so. A browser sends several of the same name if they
    /// were set for different paths. Blanks around a name do not belong to it, and the applications leave them out as well.
    pub fn cookies<'a>(&'a self, name: &str) -> impl Iterator<Item = &'a [u8]> {
        let (name, any) = name.strip_suffix('*').map_or((name, false), |start| (start, true));
        let pairs = self.header(b"cookie").flat_map(|line| line.split(|&c| c == b';'));
        pairs.filter_map(move |pair| {
            let (written, value) = pair.split_at(pair.iter().position(|&c| c == b'=')?);
            let rest = written.trim_ascii().strip_prefix(name.as_bytes())?;
            (any || rest.is_empty()).then(|| value[1..].trim_ascii_end())
        })
    }

    /// All fields of the query with this name, also with signs written like `%74`: the application reads those all the same.
    pub fn fields<'a>(&'a self, name: &str) -> impl Iterator<Item = &'a [u8]> {
        let pairs = self.query().into_iter().flat_map(|query| query.split(|&c| c == b'&'));
        pairs.filter_map(move |pair| {
            let (written, value) = pair.split_at(pair.iter().position(|&c| c == b'=')?);
            let mut plain = Vec::new();
            firewall::transform::percent_decode(written, &mut plain);
            (plain == name.as_bytes()).then(|| &value[1..])
        })
    }

    fn field(&self, name: &str) -> Option<&[u8]> {
        self.query()?.split(|&c| c == b'&').find_map(|pair| {
            let (start, rest) = pair.split_at_checked(name.len())?;
            start.eq_ignore_ascii_case(name.as_bytes()).then_some(())?;
            if rest.is_empty() { Some(rest) } else { rest.strip_prefix(b"=") }
        })
    }

    /// The signature in the link, and until when it is good, if the link says so.
    fn signature(&self) -> (Vec<u8>, Option<Vec<u8>>) {
        let Some(rule) = self.area.settings.signed.as_ref().filter(|_| self.depth.get() <= 8) else { return Default::default() };
        self.depth.set(self.depth.get() + 1);
        let mut text = self.filled(&rule.signature);
        self.depth.set(self.depth.get() - 1);
        let until = text.iter().position(|&c| c == b',').map(|at| text.split_off(at)[1..].to_vec());
        (text, until)
    }

    /// What the check of the token has found that this block asks for. It is checked once, as soon as somebody wants to know.
    /// In a block that asks for none, this is what was found on the way there.
    pub fn token(&self) -> Option<Rc<Checked<'s>>> {
        let area: &'s Area = self.area;
        // What says where the token stands may ask for its claims. They are empty as long as it is not checked.
        let Ok(mut found) = self.token.try_borrow_mut() else { return None };
        let is_checked = |rule: &Token| found.as_ref().is_some_and(|found| std::ptr::eq(found.rule, rule));
        if let Some(rule) = area.settings.token.as_deref().filter(|rule| !is_checked(rule)) {
            *found = Some(Rc::new(Checked::new(self, rule)));
        }
        found.clone()
    }

    /// `1` if the link is signed as this block wants it, `0` if its time is over, and nothing if it is not. A request that has passed
    /// keeps its word when it goes on to another path.
    pub fn signed(&self) -> &'static [u8] {
        let Some(rule) = &self.area.settings.signed else { return b"" };
        if let Some((_, says)) = self.signed.get().filter(|(known, _)| *known == rule) {
            return says;
        }
        // A text that is made of the answer finds nothing.
        self.signed.set(Some((rule, b"")));
        let (signature, until) = self.signature();
        let until = until.map(|digits| std::str::from_utf8(&digits).ok().filter(|text| !text.starts_with('+'))?.parse().ok());
        let is_right = signature::is_right(&signature, &self.filled(&rule.of), rule.is_md5);
        let says: &[u8] = match until {
            None if is_right => b"1",
            Some(Some(until @ 1u64..)) if is_right => {
                if until < here().second() {
                    b"0"
                } else {
                    b"1"
                }
            }
            _ => b"",
        };
        self.signed.set(Some((rule, says)));
        says
    }

    /// Writes what a table says, with `fill` for its text.
    fn map<T>(&self, number: usize, out: &mut T, fill: impl Fn(&Self, &Text, &mut T)) {
        // Maps that lead to each other in a circle say nothing.
        let Some(map) = self.setup.config().maps.get(number).filter(|_| self.depth.get() <= 8) else { return };
        self.depth.set(self.depth.get() + 1);
        let (value, is_path) = (self.filled(&map.from), self.is_path(&map.from));
        let (text, pattern) = map.find_without(&value, |pattern| self.is_about_added(pattern, &value));
        let pattern = pattern.filter(|pattern| !pattern.names().is_empty() || text.has_parts());
        match pattern.and_then(|pattern| Some((pattern, Groups::of(pattern, &value, is_path)?))) {
            Some((pattern, groups)) => self.with_groups(pattern, groups, |known| fill(known, text, out)),
            None => fill(self, text, out),
        }
        self.depth.set(self.depth.get() - 1);
    }

    /// The number of the request, 32 letters and digits.
    pub fn written_id(&self) -> String {
        format!("{:032x}", self.id())
    }

    fn id(&self) -> u128 {
        if self.id.get() == 0 {
            thread_local!(static KEYS: (RandomState, RandomState, Cell<u64>) = (RandomState::new(), RandomState::new(), Cell::new(0)));
            self.id.set(KEYS.with(|(first, second, count)| {
                count.set(count.get() + 1);
                let half = |key: &RandomState| {
                    let mut hasher = key.build_hasher();
                    hasher.write_u64(count.get());
                    u128::from(hasher.finish())
                };
                half(first) << 64 | half(second)
            }));
        }
        self.id.get()
    }

    /// Something about the encryption, or nothing without one.
    fn secure(&self, what: impl FnOnce(&Secure) -> &str) -> &[u8] {
        self.visitor.secure.as_deref().map_or(b"", |secure| what(secure).as_bytes())
    }

    /// Whether the visitor has shown a certificate that is good.
    pub fn is_certified(&self) -> bool {
        self.visitor.secure.as_ref().is_some_and(|secure| secure.identity.is_some())
    }

    /// Something about the certificate of the visitor.
    fn identity(&self, what: impl FnOnce(&Identity) -> &String) -> &[u8] {
        self.secure(|secure| secure.identity.as_deref().map_or("", |identity| what(identity)))
    }

    fn defined(&self, number: usize) -> bool {
        self.slots.get(number).is_some_and(Option::is_some) || self.by_maps.borrow().iter().any(|(slot, _)| *slot == number)
    }

    /// As with `$http_api_key` in nginx, two names are taken only as written.
    fn accepts_underscores(&self, name: &str) -> bool {
        self.area.settings.underscores && !["user-agent", "x-forwarded-for"].iter().any(|exact| exact.eq_ignore_ascii_case(name))
    }

    /// The log uses a dash for a missing value, but preserves an explicitly empty one.
    pub fn present(&self, value: &Value) -> bool {
        match value {
            Value::Map(_) => true,
            Value::Slot(number) => self.defined(*number),
            Value::Group(number) => self.groups.borrow().get(*number).is_some(),
            Value::Field(name) => self.field(name).is_some(),
            Value::Cookie(name) => self.cookie(name).is_some(),
            Value::Header(name) | Value::HeaderLines(name) if self.accepts_underscores(name) => {
                self.places.lines(&self.head).any(|line| http::value_of_either(line, name.as_bytes()).is_some())
            }
            Value::Header(name) | Value::HeaderLines(name) => self.header(name.as_bytes()).next().is_some(),
            Value::Answer(name) => values(&self.answer_lines, name.as_bytes()).next().is_some(),
            Value::AppHeader(name) => values(&self.reply.lines, name.as_bytes()).next().is_some(),
            _ => false,
        }
    }

    pub fn value(&self, value: &Value, out: &mut Vec<u8>) {
        let part: &[u8] = match value {
            Value::Header(name) if name.eq_ignore_ascii_case("cookie") && signin::has_own(self.lines()) => {
                let all: Vec<_> = self.header(b"cookie").map(signin::others).filter(|one| !one.is_empty()).collect();
                return join(all.iter().map(Vec::as_slice), between(name), out);
            }
            Value::Header(name) if self.accepts_underscores(name) => {
                let all = self.places.lines(&self.head).filter_map(|line| http::value_of_either(line, name.as_bytes()));
                return join(all, between(name), out);
            }
            Value::Header(name) => return join(self.header(name.as_bytes()), between(name), out),
            Value::HeaderLines(name) => {
                let mut add = |line: &[u8]| {
                    out.extend_from_slice(line);
                    out.push(b'\n');
                };
                if name == "cookie" && signin::has_own(self.lines()) {
                    self.header(b"cookie").map(signin::others).filter(|one| !one.is_empty()).for_each(|one| add(&one));
                } else if self.accepts_underscores(name) {
                    let all = self.places.lines(&self.head).filter_map(|line| http::value_of_either(line, name.as_bytes()));
                    all.for_each(add);
                } else {
                    self.header(name.as_bytes()).for_each(add);
                }
                return;
            }
            Value::Host => {
                let name = self.header(b"host").next().map(host).filter(|name| !name.is_empty());
                return match name {
                    Some(name) => out.extend_from_slice(&name),
                    None => self.write_site(out),
                };
            }
            Value::Path => self.path(),
            Value::RawPath if self.is_rewritten || self.is_goal => return encode(self.path(), out),
            Value::RawPath => self.asked_path(),
            Value::Uri if self.is_goal => {
                encode(self.path(), out);
                return self.value(&Value::MarkedQuery, out);
            }
            Value::Uri => self.target(),
            Value::Query => self.query().unwrap_or_default(),
            Value::MarkedQuery => {
                if let Some(query) = self.query() {
                    out.push(b'?');
                    out.extend_from_slice(query);
                }
                return;
            }
            Value::Mark if self.query().is_some() => b"?",
            Value::Method => self.judged_method(),
            Value::Scheme if self.is_secure() => b"https",
            Value::Scheme => b"http",
            Value::Https if self.is_secure() => b"on",
            Value::Tls => self.secure(|secure| secure.version),
            Value::TlsCipher => self.secure(|secure| secure.cipher),
            Value::TlsName => self.secure(|secure| secure.name.as_deref().unwrap_or_default()),
            Value::TlsGroup => self.secure(|secure| secure.group.map_or("", tls::group_name)),
            Value::TlsQuantum if self.visitor.secure.as_ref().is_some_and(|secure| secure.group.is_some_and(tls::is_quantum_safe)) => {
                b"yes"
            }
            Value::TlsQuantum => b"no",
            Value::TlsResumed => self.secure(|secure| if secure.is_resumed { "r" } else { "." }),
            Value::TlsClient => self.secure(|secure| if secure.identity.is_some() { "SUCCESS" } else { "NONE" }),
            Value::TlsClientName => self.identity(|identity| &identity.subject),
            Value::TlsClientIssuer => self.identity(|identity| &identity.issuer),
            Value::TlsClientSerial => self.identity(|identity| &identity.serial),
            Value::TlsClientPrint => self.identity(|identity| &identity.fingerprint),
            Value::Protocol => self.protocol(),
            Value::Request if self.is_goal || self.is_named => {
                out.extend_from_slice(self.judged_method());
                out.push(b' ');
                self.value(&Value::Uri, out);
                out.push(b' ');
                self.protocol()
            }
            Value::Request => self.head[..self.places.first()].trim_ascii_end(),
            Value::Client => return write_ip(self.client.ip(), out),
            Value::ClientNetwork => return write_ip(network(self.client.ip()), out),
            Value::ClientPort => return write(out, self.client.port()),
            Value::Peer => return write_ip(self.visitor.peer.ip(), out),
            Value::ForwardedFor => {
                let before = out.len();
                join(self.header(b"x-forwarded-for"), b", ", out);
                if out.len() > before {
                    out.extend_from_slice(b", ");
                }
                return write_ip(self.client.ip(), out);
            }
            Value::ServerAddress => return write_ip(self.visitor.server.ip(), out),
            Value::ServerPort => return write(out, self.visitor.server.port()),
            Value::FrontAddress => return write_ip(self.reached().ip(), out),
            Value::FrontPort => return write(out, self.reached().port()),
            Value::FrontClient => return self.visitor.told.iter().for_each(|told| write_ip(told.from.ip(), out)),
            Value::FrontClientPort => return self.visitor.told.iter().for_each(|told| write(out, told.from.port())),
            Value::ServerName => self.setup.live.machine.as_bytes(),
            Value::Site => return self.write_site(out),
            Value::File => return out.extend_from_slice(&self.file(self.path()).unwrap_or_default()),
            Value::Root | Value::RealRoot => {
                let mut root = Vec::new();
                if let Some(folder) = &self.area.settings.root {
                    let _ = self.folder(&folder.root, &mut root);
                }
                let entry = (*value == Value::RealRoot).then(|| self.setup.look(&root, None, false));
                return out.extend_from_slice(entry.as_ref().map_or(&root, |entry| entry.real(&root)));
            }
            Value::Script => return out.extend_from_slice(&self.script().0),
            Value::ScriptRest => return out.extend_from_slice(&self.script().1),
            Value::Cookie(name) => self.cookie(name).unwrap_or_default(),
            Value::Field(name) => self.field(name).unwrap_or_default(),
            Value::Group(number) => return out.extend_from_slice(self.groups.borrow().get(*number).unwrap_or_default()),
            Value::Slot(number) => match self.slots.get(*number) {
                Some(Some(slot)) => &slot.text,
                _ => {
                    let found = self.by_maps.borrow();
                    let text = found.iter().find(|(slot, _)| slot == number).map_or(&b""[..], |(_, found)| &found.text);
                    return out.extend_from_slice(text);
                }
            },
            Value::Defined(number) => {
                if self.defined(*number) {
                    b"yes"
                } else {
                    b"no"
                }
            }
            Value::Map(number) => return self.map(*number, out, Self::fill),
            Value::Answer(name) => return join(values(&self.answer_lines, name.as_bytes()), between(name), out),
            Value::AppHeader(name) => return join(values(&self.reply.lines, name.as_bytes()), between(name), out),
            Value::Login(name) => {
                if let Some(session) = &self.rare.signed_in {
                    signin::write(session, name, out);
                }
                return;
            }
            Value::Token(name) => {
                if let Some(token) = self.token() {
                    token.write(name, out);
                }
                return;
            }
            Value::TokenHead(name) => {
                if let Some(token) = self.token() {
                    token.write_head(name, out);
                }
                return;
            }
            Value::User => &self.user,
            Value::RequestSize => return write(out, self.size()),
            Value::Id => {
                out.extend_from_slice(self.written_id().as_bytes());
                return;
            }
            Value::Signed => self.signed(),
            Value::SignedUntil => return out.extend_from_slice(&self.signature().1.unwrap_or_default()),
            Value::Status => return write(out, self.status),
            Value::Sent => return write(out, self.sent),
            Value::SentBody => return write(out, self.sent.saturating_sub(self.sent_head)),
            Value::Seconds => return seconds(here().now().saturating_sub(self.began), out),
            Value::Time => return clock::local(false, out),
            Value::TimeIso => return clock::local(true, out),
            Value::TimeUnix => return seconds(here().time(), out),
            Value::Connection => return write(out, self.visitor.number),
            Value::ConnectionRequests => return write(out, self.visitor.requests.get()),
            Value::Cache => self.cache.as_bytes(),
            Value::App => return out.extend_from_slice(self.app().0.as_bytes()),
            Value::AppPort => return out.extend_from_slice(self.app().1.as_bytes()),
            Value::AppAddress => self.reply.name().as_bytes(),
            Value::AppStatus if self.reply.status > 0 => return write(out, self.reply.status),
            Value::AppSeconds if self.reply.status > 0 => return seconds(self.reply.whole, out),
            Value::AppConnect if self.reply.status > 0 => return seconds(self.reply.connected, out),
            Value::AppHead if self.reply.status > 0 => return seconds(self.reply.head, out),
            Value::AppSize if self.reply.status > 0 => return write(out, self.reply.size),
            Value::Version => env!("CARGO_PKG_VERSION").as_bytes(),
            Value::Process => return write(out, guard::number()),
            place if place.is_place() => return self.setup.atlas().write(self.client.ip(), place, out),
            Value::Http2 if self.protocol() == b"HTTP/2.0" => b"h2",
            Value::Http3 if self.protocol() == b"HTTP/3.0" => b"h3",
            // What does not apply to this request is empty.
            _ => b"",
        };
        out.extend_from_slice(part);
    }

    /// The application of the block as the configuration names it, and its port. The usual port is not part of the name.
    fn app(&self) -> (String, String) {
        let Answer::App(app) = &self.area.answer else { return Default::default() };
        let name = match &app.to {
            To::Group(number) => self.setup.config().groups[*number].name.clone(),
            // An address may be made of itself, by a detour.
            To::Text(_) if self.depth.get() > 8 => return Default::default(),
            To::Text(text) => {
                self.depth.set(self.depth.get() + 1);
                let address = self.filled(text);
                self.depth.set(self.depth.get() - 1);
                application::split(&address).map_or_else(String::new, |(host, _)| host)
            }
        };
        if name.starts_with("unix:") {
            return ("localhost".to_owned(), String::new());
        }
        let usual = if app.tls { "443" } else { "80" };
        match name.rsplit_once(':') {
            Some((host, port)) if !port.ends_with(']') => (if port == usual { host.to_owned() } else { name.clone() }, port.to_owned()),
            _ => (name, usual.to_owned()),
        }
    }

    pub fn protocol(&self) -> &[u8] {
        &self.head[self.method + self.target + 2..self.places.first() - 2]
    }

    /// How many bytes have come for it.
    pub fn size(&self) -> u64 {
        self.head.len() as u64 + self.body
    }
}

impl Reply {
    /// The application has got more of the request just now, so its time begins again.
    pub fn restart(&mut self) {
        self.since.iter_mut().for_each(|since| *since = Instant::now());
    }

    /// Counts what it has answered, if it has.
    pub fn count(&self, is_copy: bool) {
        if let (Some(member), Some(since), 1..) = (&self.member, self.since, self.status) {
            member.count_answer(self.status, since.elapsed(), is_copy);
        }
    }

    fn name(&self) -> &str {
        self.member.as_ref().map_or("", |member| &member.name)
    }
}

impl Groups {
    /// What a pattern finds in a value, if it fits.
    fn of(pattern: &Pattern, value: &[u8], is_of_path: bool) -> Option<Self> {
        let mut groups = Self { is_of_path, ..Self::default() };
        let fits = pattern.captures(value, &mut |number, text| {
            if number < 10 {
                groups.ends.resize(number, groups.text.len());
                groups.text.extend_from_slice(text);
                groups.ends.push(groups.text.len());
            }
        });
        fits.then_some(groups)
    }

    fn get(&self, number: usize) -> Option<&[u8]> {
        let start = if number == 0 { 0 } else { *self.ends.get(number - 1)? };
        self.text.get(start..*self.ends.get(number)?)
    }
}

fn write(out: &mut Vec<u8>, what: impl std::fmt::Display) {
    let _ = write!(out, "{what}");
}

fn write_ip(ip: IpAddr, out: &mut Vec<u8>) {
    let IpAddr::V4(ip) = ip.to_canonical() else { return write(out, ip) };
    for (n, number) in ip.octets().into_iter().enumerate() {
        if n > 0 {
            out.push(b'.');
        }
        if number > 99 {
            out.push(b'0' + number / 100);
        }
        if number > 9 {
            out.push(b'0' + number / 10 % 10);
        }
        out.push(b'0' + number % 10);
    }
}

fn seconds(thousandths: u64, out: &mut Vec<u8>) {
    let _ = write!(out, "{}.{:03}", thousandths / 1000, thousandths % 1000);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each request that waits for its application holds this much. What only some sites need belongs into `Rare`.
    #[test]
    fn a_request_stays_small() {
        assert!(size_of::<Known>() <= 1136, "{}", size_of::<Known>());
        assert!(size_of::<crate::exchange::Plan>() <= 1664, "{}", size_of::<crate::exchange::Plan>());
    }

    #[test]
    fn what_is_rare_gets_memory_when_it_is_written() {
        let mut rare: Seldom<Rare> = Seldom::EMPTY;
        assert!(rare.added.is_none() && rare.rules.is_empty() && rare.there().is_none());
        rare.own().added = Some(b"/a/".to_vec());
        assert_eq!(rare.added.as_deref(), Some(&b"/a/"[..]));
        assert!(rare.there().is_some_and(|rare| rare.added.take().is_some()));
        assert!(rare.added.is_none() && rare.there().is_some());
    }

    #[test]
    fn cleans_paths() {
        let is = |path: &str| clean(path.as_bytes()).map(|new| new.map(|new| String::from_utf8(new).unwrap()));
        assert_eq!((is("/"), is("/a/b.html"), is("/a.b/c")), (Some(None), Some(None), Some(None)));
        for (path, expected) in [
            ("/a//b", "/a/b"),
            ("/a/./b/", "/a/b/"),
            ("/a/b/../c", "/a/c"),
            ("/a/b/..", "/a/"),
            ("/%61%2Fb", "/a/b"),
            ("/a/%2e%2e/b", "/b"),
            ("/.well-known/x", "/.well-known/x"),
            ("//", "/"),
            ("/caf%C3%A9 ", "/café "),
        ] {
            assert_eq!(is(path), Some(Some(expected.to_owned())), "{path}");
        }
        for path in ["/..", "/a/../../b", "/%2e%2e/etc/passwd", "/a%", "/a%4", "/%zz", "/a%00b"] {
            assert_eq!(is(path), None, "{path}");
        }
    }

    #[test]
    fn encodes_paths() {
        let mut out = Vec::new();
        encode("/a b/é?#%\r\n~".as_bytes(), &mut out);
        assert_eq!(out, b"/a%20b/%C3%A9%3F%23%25%0D%0A~");
    }

    #[test]
    fn finds_the_name_of_a_host() {
        assert_eq!(
            (host(b"Example.COM:8080"), host(b"[::1]:80"), host(b"a.test.")),
            (b"example.com".into(), b"[::1]".into(), b"a.test".into())
        );
    }
}
