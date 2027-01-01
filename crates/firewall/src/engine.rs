//! Runs compiled rules on requests and responses.
use crate::{
    audit::{self, Kind, Parts},
    bits::Bits,
    body::{self, guess, guess::Guess, json, message, multipart, xml},
    filter::{Filter, Known, Quick, Scratch, Views, What},
    fold::{Fold, looks_at_last_match},
    judge::{self, effort},
    memo::Memo,
    memory::{Facts, Kept, Memory, Opened},
    operator::Operator,
    pattern::{self, Pattern},
    program::{Change, Control, Link, Mode, Name, Outcome, PHASES, Pick, Processor, Program, Remember, Rule, SetVar, Target},
    secret,
    template::{Names, Piece, Template, number},
    transform::{Transform, base64_decode, percent_decode, url_decode},
    vars::{Source, Var, VarSet},
};
use std::{
    borrow::Cow,
    collections::HashSet,
    io::Write,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    Deny(u16),
    /// Close the connection without an answer.
    Drop,
    Redirect(u16, Vec<u8>),
}

pub struct Request<'a> {
    pub method: &'a [u8],
    /// The target as it was sent: `/path?query` or `http://host/path?query`.
    pub target: &'a [u8],
    /// `HTTP/1.1`
    pub protocol: &'a [u8],
    pub headers: &'a [(&'a [u8], &'a [u8])],
    pub client: SocketAddr,
    pub server: SocketAddr,
    /// The rules only write down what they find.
    pub watch: bool,
    pub purpose: Purpose,
    /// Another firewall has judged this request. Rules know what it has counted, but do not count it again.
    pub is_counted: bool,
}

/// What a request is for. The rules know pages, and would take the other two for an attack.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub enum Purpose {
    #[default]
    Page,
    /// The content has a kind that the server knows, although the list of allowed kinds lacks it.
    Call,
    /// Somebody works with the files of a folder that is open as a drive.
    Files,
}

/// The rule of the OWASP project that compares the kind of content with a list,
/// So many bytes of an uploaded file the rules see that read loosely.
const BEGINNING: usize = 16 << 10;

const ABOUT_KINDS: &[u32] = &[920420];
/// and those that know no other methods, headers and names of files than those of pages.
const ABOUT_FILES: &[u32] = &[
    200_027, 200_074, 200_075, 200_076, 200_077, 200_078, 202_000, 202_007, 202_008, 202_009, 911_100, 920_340, 920_420, 920_440, 920_450,
    920_451, 920_500, 920_640, 930_130,
];

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Hash)]
pub struct Span {
    start: u32,
    end: u32,
}

impl Span {
    fn range(self) -> std::ops::Range<usize> {
        self.start as usize..self.end as usize
    }

    pub(crate) fn len(self) -> usize {
        self.range().len()
    }
}

#[derive(Clone)]
pub(crate) struct Value {
    pub source: Source,
    pub name: Span,
    /// Comes right after the name, or is the name.
    pub data: Span,
}

impl Value {
    /// The name and the data together.
    pub fn whole(&self) -> Span {
        Span { start: self.name.start, end: self.data.end }
    }
}

/// Where a text stood in a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Place {
    Address,
    Value,
    Name,
    Cookie,
    Header,
    File,
    Document,
}

impl Place {
    fn of(source: Source) -> Option<Self> {
        let is = |vars: &[Var]| vars.iter().any(|v| source.is(*v));
        use Var::*;
        Some(match () {
            () if is(&[Args]) => Self::Value,
            () if is(&[RequestHeaders]) => Self::Header,
            () if is(&[RequestCookies]) => Self::Cookie,
            () if is(&[ArgsNames, RequestCookiesNames]) => Self::Name,
            () if is(&[RequestFilename]) => Self::Address,
            () if is(&[Files, FilesNames]) => Self::File,
            () if is(&[XmlText, XmlAttributes]) => Self::Document,
            () => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Data {
    None,
    Number(i64),
    Text(Span),
}

/// Something a rule can test: a value, a number of values, or a variable that rules set.
#[derive(Clone, Copy)]
struct Item {
    var: Var,
    name: Label,
    data: Data,
}

#[derive(Clone, Copy)]
enum Label {
    None,
    Text(Span),
    Slot(u16),
}

/// A value that matches the first test of a rule, or may do so.
#[derive(Clone)]
struct Hit {
    value: u32,
    /// The text that was tested. `None` when nobody has needed it since.
    text: Option<Span>,
    next: u32,
}

const NONE: u32 = u32::MAX;
const NOWHERE: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);

/// What the filter leaves for the rules to check.
#[derive(Clone, Default)]
pub(crate) struct Hits {
    list: Vec<Hit>,
    first: Vec<u32>,
    last: Vec<u32>,
    /// The rules with something in the list.
    listed: Bits,
    /// The rules that have to run.
    pub rules: Bits,
}

impl Hits {
    /// Added to the number of a rule: this value alone is no reason to run it.
    pub const QUIET: u32 = 1 << 31;

    fn reset(&mut self, rules: usize) {
        self.list.clear();
        self.first.resize(rules, NONE);
        self.last.resize(rules, NONE);
        self.listed.reset(rules);
        self.rules.reset(rules);
    }

    pub fn push(&mut self, rule: u32, value: usize, text: Span) {
        let (rule, quiet) = ((rule & !Self::QUIET) as usize, rule & Self::QUIET != 0);
        let at = self.list.len() as u32;
        self.list.push(Hit { value: value as u32, text: (!quiet).then_some(text), next: NONE });
        if self.listed.has(rule) {
            self.list[self.last[rule] as usize].next = at;
        } else {
            self.listed.set(rule);
            self.first[rule] = at;
        }
        self.last[rule] = at;
        if !quiet {
            self.rules.set(rule);
        }
    }
}

/// A rule that matched and is to be logged.
#[derive(Clone)]
pub struct Event {
    pub rule: usize,
    pub(crate) message: Span,
    pub(crate) data: Span,
    /// What matched, in words. Only the audit log needs it.
    pub(crate) found: Span,
    /// The parts of the request in which it found something, each in a line. An exception names them.
    pub(crate) fields: Span,
    /// The first signs of what it found there, without secrets.
    pub(crate) piece: Span,
    /// The rule ended the request.
    pub(crate) denies: bool,
}

/// What a thread keeps from one request to the next. It changes how long the work takes, never the result.
#[derive(Default)]
pub struct Worker {
    /// What each phase does with values, with the short filters and the full ones.
    views: [[Views; PHASES]; 2],
    /// The firewall they belong to.
    firewall: u64,
    pub(crate) memo: Memo,
    pub(crate) scratch: Scratch,
}

/// Everything known about one request. Meant to be used again for the next one.
#[derive(Clone)]
pub struct Inspection {
    pub(crate) arena: Vec<u8>,
    pub(crate) values: Vec<Value>,
    pub(crate) slots: Vec<Data>,
    /// Variables whose name was made up while the rules ran.
    extra: Vec<(Var, Span, Data)>,
    /// Collections that rules opened. `slots` and `extra` have what was in them then.
    opened: Vec<Opened>,
    /// Rules set variables of a collection that was not open.
    loose: bool,
    /// Nobody sent this request, so it must not be remembered.
    trial: bool,
    /// What rules keep of this request is kept already, by the inspection of another firewall.
    pub is_counted: bool,
    /// The rules have nothing more to say about it.
    pub is_over: bool,
    pub(crate) hits: Hits,
    /// Rules that a `ctl` action turned off.
    removed: Bits,
    /// Targets that a `ctl` action hides: the rule, link and action that say so.
    hidden: Vec<(u32, u16, u16)>,
    /// Single values that one hides, each with the set of rules. A form can have as many of them as it has fields, so nobody goes through them all.
    hidden_values: HashSet<(usize, Span)>,
    /// The sets that stand in it.
    hiding: Vec<usize>,
    has_hidden: Bits,
    /// Rules that no guard skips.
    active: Bits,
    /// Whether `active` has to be worked out again.
    stale: bool,
    /// How many values went through the filter, and the rules they were tried on.
    scanned: usize,
    covered: Bits,
    pub(crate) mode: Mode,
    audit: audit::Engine,
    /// The bodies of the request and of the answer, if a record shows them.
    pub(crate) sent: Vec<u8>,
    pub(crate) received: Vec<u8>,
    /// Values that no log shows, and how many of `values` were looked at for them.
    concealed: Vec<Span>,
    looked_at: usize,
    /// What a record of the audit log holds.
    pub(crate) parts: Parts,
    content_type: Span,
    /// The request line and the headers, if a rule looks at the whole request.
    head: Span,
    /// How many more arguments the request may have, and the size of those it had.
    arguments_left: usize,
    /// How many bytes the values in the body may still have.
    text_left: usize,
    arguments_size: usize,
    processor: Option<Processor>,
    xml_arguments: xml::Mode,
    force_body: bool,
    /// The body is stored as a file, as a PUT to /files/build.sh does.
    is_stored: bool,
    /// Its address is the name of a program, as in `PUT /a.php`.
    is_program: bool,
    request_body: bool,
    response_body: bool,
    /// The rules want to see a response of this type.
    response_fits: bool,
    /// How much work it was to read what resembles an attack.
    pub(crate) work: usize,
    /// Why the request was refused without a rule.
    refused: Option<&'static str>,
    body_length: usize,
    uploads: Vec<Arc<tempfile::NamedTempFile>>,
    inspections: crate::inspect::Budget,
    /// How long the patterns that take time may still take.
    pattern_time: Duration,
    script_calls: u8,
    script_error: bool,
    regex_error: bool,
    regex_limit: bool,
    body_error: Option<Cow<'static, str>>,
    multipart: multipart::Report,
    bad_url_encoding: bool,
    highest_severity: u8,
    pub(crate) rule: usize,
    matched: Option<Item>,
    matches: Vec<Item>,
    events: Vec<Event>,
    /// What only the audit log shows, each with the number of `events` before it.
    quiet: Vec<(usize, Event)>,
    /// A rule that refuses has matched, whether the rules watch or not.
    would_deny: bool,
    /// A rule ended the request.
    is_denied: bool,
    /// The first phase that runs again after an `allow`.
    resume: usize,
    started: Instant,
    client: SocketAddr,
    server: SocketAddr,
    pub(crate) buffer: Vec<u8>,
    items: Vec<Item>,
    /// The request starts with the work that was done beforehand and did nothing yet that contradicts it.
    folded: bool,
    /// The request contradicts it now.
    upset: bool,
    /// The rules before this one had their turn.
    at: usize,
    /// The filter for the phases after the answer has taken over.
    answered: bool,
    /// Off only in tests, which check that the filter never changes a result.
    pub use_filter: bool,
}

impl Default for Inspection {
    fn default() -> Self {
        Self {
            arena: Vec::new(),
            values: Vec::new(),
            slots: Vec::new(),
            extra: Vec::new(),
            opened: Vec::new(),
            loose: false,
            trial: false,
            is_counted: false,
            is_over: false,
            hits: Hits::default(),
            removed: Bits::default(),
            hidden: Vec::new(),
            hidden_values: HashSet::new(),
            hiding: Vec::new(),
            has_hidden: Bits::default(),
            active: Bits::default(),
            stale: true,
            scanned: 0,
            covered: Bits::default(),
            mode: Mode::Off,
            audit: audit::Engine::Off,
            sent: Vec::new(),
            received: Vec::new(),
            concealed: Vec::new(),
            looked_at: 0,
            parts: audit::Audit::default().parts,
            content_type: Span::default(),
            head: Span::default(),
            arguments_left: 0,
            text_left: 0,
            arguments_size: 0,
            processor: None,
            xml_arguments: xml::Mode::Off,
            force_body: false,
            is_stored: false,
            is_program: false,
            request_body: false,
            response_body: false,
            response_fits: false,
            work: 0,
            refused: None,
            body_length: 0,
            uploads: Vec::new(),
            inspections: Default::default(),
            pattern_time: pattern::TIME,
            script_calls: 0,
            script_error: false,
            regex_error: false,
            regex_limit: false,
            body_error: None,
            multipart: multipart::Report::default(),
            bad_url_encoding: false,
            highest_severity: 255,
            rule: 0,
            matched: None,
            matches: Vec::new(),
            events: Vec::new(),
            quiet: Vec::new(),
            would_deny: false,
            is_denied: false,
            resume: 0,
            started: Instant::now(),
            client: NOWHERE,
            server: NOWHERE,
            buffer: Vec::new(),
            items: Vec::new(),
            folded: false,
            upset: false,
            at: 0,
            answered: false,
            use_filter: true,
        }
    }
}

/// Writes an address as text. IPv4 comes with every request, so it goes without the machinery that formats everything.
fn write_address(address: IpAddr, out: &mut Vec<u8>) {
    let IpAddr::V4(address) = address else {
        let _ = write!(out, "{address}");
        return;
    };
    for (i, n) in address.octets().into_iter().enumerate() {
        if i > 0 {
            out.push(b'.');
        }
        if n >= 100 {
            out.push(b'0' + n / 100);
        }
        if n >= 10 {
            out.push(b'0' + n / 10 % 10);
        }
        out.push(b'0' + n % 10);
    }
}

/// Spans cannot reach further. The request is refused when its texts take this much.
const FULL: usize = if cfg!(test) { 1 << 20 } else { u32::MAX as usize };
/// What an inspection may hold on to for the next request.
const KEPT: usize = 1 << 22;
/// Longer messages are cut in the log.
const LONGEST_MESSAGE: usize = 512;
/// So many parts of a request are named for a rule, and so long a name may be.
const FIELDS: usize = 8;
const LONGEST_FIELD: usize = 120;
/// So much is kept of what a rule has found, and so much of it stands before that place.
const LONGEST_PIECE: usize = 100;
const BEFORE: usize = 30;
/// What `MODSEC_BUILD` says: ModSecurity 3.0.19, the version whose tests this engine runs.
const BUILD: &[u8] = b"030019100";

/// Adds a text to the others. There is no room beyond `FULL`.
pub(crate) fn store(arena: &mut Vec<u8>, s: &[u8]) -> Span {
    let start = arena.len();
    arena.extend_from_slice(&s[..s.len().min(FULL.saturating_sub(start))]);
    Span { start: start as u32, end: arena.len() as u32 }
}

pub struct Firewall {
    pub program: Program,
    pub(crate) fold: Fold,
    /// Filters without the rules that were run beforehand, for phases 1 and 2 and for the others.
    short: [Filter; 2],
    /// Filters with all rules, for requests that leave what was foreseen.
    full: [Filter; 2],
    id: u64,
    about_kinds: Vec<usize>,
    about_files: Vec<usize>,
    slow: [bool; PHASES + 1],
    /// What outlives a request, and the number under which these rules keep it there.
    memory: Option<(Arc<Memory>, u64)>,
}

/// A body that came packed.
pub struct Unpacked<'a> {
    pub text: &'a [u8],
    /// Whether this is only the start of the text, because nobody unpacks more of one.
    pub is_cut: bool,
    /// Whether some of it cannot be unpacked here, and perhaps elsewhere.
    pub has_secrets: bool,
    /// What the applications read that do not unpack it, or not as often: the bytes as they came, and what is between them and the text.
    pub packed: &'a [&'a [u8]],
}

impl Firewall {
    pub fn new(program: Program) -> Self {
        static COUNT: AtomicU64 = AtomicU64::new(1);
        let fold = Fold::none(&program);
        // Only rules that run can be seen by one that asks for the last match.
        let shortcuts = !program.rules.iter().any(looks_at_last_match);
        let mut known = Known::new();
        let mut filters = |p: &Program, fold: &Fold| {
            [0..p.starts[2], p.starts[2]..p.starts[PHASES]].map(|rules| Filter::new(p, rules, fold, shortcuts, &mut known))
        };
        let full = filters(&program, &fold);
        let [about_kinds, about_files] = [ABOUT_KINDS, ABOUT_FILES].map(|ids| {
            let is_one = |(_, rule): &(usize, &crate::program::Rule)| ids.contains(&rule.id);
            program.rules.iter().enumerate().filter(is_one).map(|(at, _)| at).collect()
        });
        let id = COUNT.fetch_add(1, Relaxed);
        let has_slow = |phase: usize| {
            phase > 0 && program.rules[program.starts[phase - 1]..program.starts[phase]].iter().any(|rule| rule.links.iter().any(is_slow))
        };
        let slow = std::array::from_fn(has_slow);
        let mut f = Self { short: full.clone(), full, program, fold, id, about_kinds, about_files, slow, memory: None };
        if shortcuts {
            f.fold = Fold::new(&f);
            f.short = filters(&f.program, &f.fold);
        }
        // This also compiles the patterns that ordinary requests need. All threads share them.
        f.worker();
        Pattern::forget();
        f
    }

    /// Whether rules of this phase can take long for one value: they run a script or a program, look around themselves, or read a pattern that
    /// comes with the request. Nobody else should wait for that.
    pub fn is_slow(&self, phase: usize) -> bool {
        self.slow[phase]
    }

    /// Lets rules know a visitor again who comes back. Without a memory, collections live as long as the request.
    pub fn with_memory(mut self, memory: Arc<Memory>) -> Self {
        let owner = memory.owner(&self.program.settings.web_app_id);
        self.memory = Some((memory, owner));
        self
    }

    /// A worker for the thread that asks. It has seen a few ordinary requests, so the first visitor does not wait for what is
    /// built when it is needed.
    pub fn worker(&self) -> Worker {
        let browser: [(&[u8], &[u8]); 7] = [
            (b"Host", b"www.example.org"),
            (b"User-Agent", b"Mozilla/5.0 (X11; Linux x86_64; rv:145.0) Gecko/20100101 Firefox/145.0"),
            (b"Accept", b"text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
            (b"Accept-Language", b"en-US,en;q=0.5"),
            (b"Accept-Encoding", b"gzip, deflate, br"),
            (b"Referer", b"https://www.example.com/search?q=a+b"),
            (b"Cookie", b"session=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U; theme=dark"),
        ];
        let requests: [[&[u8]; 4]; 3] = [
            [b"GET", b"/shop/search?q=glass+bottle&page=2", b"", b""],
            [
                b"POST",
                b"/contact",
                b"application/x-www-form-urlencoded",
                b"name=Jane+Doe&email=jane%40example.org&message=Hello%2C+it%27s+me",
            ],
            [b"POST", b"/api/cart", b"application/json", b"{\"item\":17,\"note\":\"It's a gift, please wrap it\"}"],
        ];
        let (mut w, mut t) = (Worker::default(), Inspection { trial: true, ..Inspection::default() });
        for [method, target, kind, body] in requests {
            let length = body.len().to_string();
            let mut headers = browser.to_vec();
            if !body.is_empty() {
                headers.extend([(b"Content-Type".as_slice(), kind), (b"Content-Length", length.as_bytes())]);
            }
            let address = SocketAddr::from(([127, 0, 0, 1], 80));
            self.request_head(
                &mut w,
                &mut t,
                &Request {
                    method,
                    target,
                    protocol: b"HTTP/1.1",
                    headers: &headers,
                    client: address,
                    server: address,
                    watch: false,
                    purpose: Purpose::Page,
                    is_counted: false,
                },
            );
            self.request_body(&mut w, &mut t, body);
            self.response_head(&mut w, &mut t, b"HTTP/1.1", 200, &[(b"Content-Type", b"text/html")]);
            self.response_body(&mut w, &mut t, None);
            self.finish(&mut w, &mut t);
        }
        w
    }

    /// Says what the filters are made of.
    pub fn summary(&self) -> String {
        let [request, response] = &self.short;
        let fixed = self.fold.fixed.iter().count();
        format!("{fixed} rules settled beforehand\nrequest: {}\nresponse: {}", request.summary(), response.summary())
    }

    /// Runs phase 1. The head of a request is always complete before this.
    pub fn request_head(&self, w: &mut Worker, t: &mut Inspection, r: &Request) -> Verdict {
        t.reset(self, t.use_filter);
        if t.mode == Mode::Off {
            return Verdict::Pass;
        }
        if r.watch {
            t.mode = Mode::DetectionOnly;
        }
        (t.is_counted, t.is_over) = (r.is_counted, false);
        t.read_head(&self.program, r);
        let others: &[usize] = match r.purpose {
            Purpose::Page => &[],
            Purpose::Call => &self.about_kinds,
            Purpose::Files => &self.about_files,
        };
        others.iter().for_each(|rule| t.removed.set(*rule));
        self.phase(w, t, 1)
    }

    /// Runs phase 2. `body` is the whole body, or more of its start than the limit allows.
    pub fn request_body(&self, w: &mut Worker, t: &mut Inspection, body: &[u8]) -> Verdict {
        self.body_and_others(w, t, body, &[])
    }

    fn body_and_others(&self, w: &mut Worker, t: &mut Inspection, body: &[u8], others: &[&[u8]]) -> Verdict {
        let mut seen = &body[..0];
        if t.wants_request_body() {
            let s = &self.program.settings;
            let is_cut;
            (seen, is_cut) = within(s.request_limit, body);
            if is_cut && s.refuse_long_request && t.mode == Mode::On {
                return t.refuse(413, "the request body is longer than SecRequestBodyLimit");
            }
            t.add(&self.program, Var::InboundDataError, b"", if is_cut { b"1" } else { b"0" });
            t.read_body(&self.program, seen);
            others.iter().for_each(|bytes| t.read_packed(&self.program, bytes));
            t.keep_for_audit(b'C', seen);
        }
        t.join_request(&self.program, seen);
        self.phase(w, t, 2)
    }

    /// The same for a body that was packed.
    pub fn unpacked_body(&self, w: &mut Worker, t: &mut Inspection, body: &Unpacked) -> Verdict {
        if body.is_cut && self.program.settings.refuse_long_request && t.mode == Mode::On && t.reads(body.text) {
            return t.refuse(413, "the request body is too long once it is unpacked");
        }
        if body.has_secrets && t.wants_request_body() {
            t.complain("The body is packed, and not all of it can be unpacked. An application could find more in it.");
        }
        self.body_and_others(w, t, body.text, body.packed)
    }

    /// Judges a message of a WebSocket connection. For the rules it is the body of `r`, the request that has opened the connection. They have
    /// let the head of that request through before, so what they find in it again is not told a second time.
    pub fn message(&self, w: &mut Worker, t: &mut Inspection, r: &Request, content: &[u8]) -> Verdict {
        let verdict = self.request_head(w, t, r);
        if verdict == Verdict::Pass { self.message_behind(w, t, content) } else { verdict }
    }

    /// The same for one of many messages that come together. `head` is what `request_head` has made of `r`, once for all of them.
    pub fn next_message(&self, w: &mut Worker, t: &mut Inspection, head: &Inspection, content: &[u8]) -> Verdict {
        t.clone_from(head);
        self.message_behind(w, t, content)
    }

    fn message_behind(&self, w: &mut Worker, t: &mut Inspection, content: &[u8]) -> Verdict {
        if t.mode == Mode::Off {
            return Verdict::Pass;
        }
        t.events.clear();
        t.quiet.clear();
        t.would_deny = false;
        t.add(&self.program, Var::InboundDataError, b"", b"0");
        t.text_left = self.program.settings.request_limit_without_files;
        t.read_message(&self.program, content);
        t.keep_for_audit(b'C', content);
        t.join_request(&self.program, content);
        self.phase(w, t, 2)
    }

    /// Runs phase 3.
    pub fn response_head(&self, w: &mut Worker, t: &mut Inspection, protocol: &[u8], status: u16, headers: &[(&[u8], &[u8])]) -> Verdict {
        if t.mode == Mode::Off {
            return Verdict::Pass;
        }
        t.read_response(&self.program, protocol, status, headers);
        self.phase(w, t, 3)
    }

    /// Runs phase 4. `body` is the whole body, or more of its start than the limit allows, or nothing if the server did not hold it.
    pub fn response_body(&self, w: &mut Worker, t: &mut Inspection, body: Option<&[u8]>) -> Verdict {
        if let Some(body) = body.filter(|_| t.wants_response_body()) {
            let s = &self.program.settings;
            let (seen, is_cut) = within(s.response_limit, body);
            if is_cut && s.refuse_long_response && t.mode == Mode::On {
                return t.refuse(500, "the response body is longer than SecResponseBodyLimit");
            }
            t.add(&self.program, Var::OutboundDataError, b"", if is_cut { b"1" } else { b"0" });
            t.add(&self.program, Var::ResponseContentLength, b"", seen.len().to_string().as_bytes());
            t.add(&self.program, Var::ResponseBody, b"", &crate::body::guess::in_ascii(seen));
            t.keep_for_audit(b'E', seen);
        }
        self.phase(w, t, 4)
    }

    /// Runs phase 5, after the response was sent. Another thread may have done that already.
    pub fn finish(&self, w: &mut Worker, t: &mut Inspection) {
        if !std::mem::replace(&mut t.is_over, true) {
            self.phase(w, t, 5);
        }
        t.uploads.clear();
    }

    /// The filter for the phase a rule belongs to.
    fn filter(&self, t: &Inspection, rule: usize) -> &Filter {
        let filters = if t.folded { &self.short } else { &self.full };
        &filters[usize::from(rule >= self.program.starts[2])]
    }

    /// Goes on without the work that was done beforehand: from `at` on, every rule runs.
    fn unfold(&self, t: &mut Inspection, at: usize) {
        if !t.folded {
            return;
        }
        t.folded = false;
        for (_, slot, before) in self.fold.changes.iter().rev().take_while(|c| c.0 >= at) {
            t.slots[usize::from(*slot)] = *before;
        }
        t.hits.reset(self.program.rules.len());
        t.forget_scans();
    }

    fn phase(&self, w: &mut Worker, t: &mut Inspection, phase: usize) -> Verdict {
        if phase < t.resume || t.mode == Mode::Off {
            return Verdict::Pass;
        }
        if w.firewall != self.id {
            *w = Worker { firewall: self.id, ..Worker::default() };
            Pattern::forget();
        }
        let [start, end] = [self.program.starts[phase - 1], self.program.starts[phase]];
        if t.at != start {
            // Phases were left out, and so were rules that ran beforehand.
            self.unfold(t, t.at);
        }
        if phase > 2 && !t.answered {
            t.answered = true;
            t.forget_scans();
        }
        let mut left = t.pattern_time;
        let verdict = pattern::within(&mut left, || self.rules(w, t, phase, start, end));
        t.pattern_time = left;
        t.at = end;
        if t.arena.len() < FULL || t.mode != Mode::On || phase == 5 {
            return verdict;
        }
        t.refuse(if phase < 3 { 413 } else { 500 }, "the texts take more than 4 GB")
    }

    fn rules(&self, w: &mut Worker, t: &mut Inspection, phase: usize, mut at: usize, end: usize) -> Verdict {
        loop {
            let filter = self.filter(t, at);
            let filtered = t.use_filter && at >= filter.settled;
            let next = if filtered {
                self.next(w, t, filter, phase, at)
            } else {
                (at..end).find(|i| !t.removed.has(*i) && !(t.folded && self.fold.fixed.has(*i)))
            };
            if t.work > effort::MOST {
                let verdict = t.refuse(
                    403,
                    "too much of the request resembles an attack to read all of it. An address that has to take it needs \"rules off\"",
                );
                if t.mode == Mode::On {
                    return verdict;
                }
                t.would_deny = true;
            }
            if pattern::is_over() && phase != 5 {
                let why = "the patterns of your own rules take too long for this request. Patterns without look-around, and without a \
                           part of the request in them, are always fast";
                let verdict = t.refuse(403, why);
                if t.mode == Mode::On {
                    return verdict;
                }
                t.would_deny = true;
            }
            let Some(i) = next else { return Verdict::Pass };
            let rule = &self.program.rules[i];
            t.rule = i;
            at = i + 1;
            let by_filter = filtered && !filter.always.has(i);
            if filtered && !by_filter && filter.quick[i].as_ref().is_some_and(|q| t.fails(q)) {
                continue;
            }
            let matched = self.run(t, i, rule, rule.links.len(), by_filter);
            if t.script_error && t.mode == Mode::On {
                return t.refuse(500, "Check the rule script and its resource limits");
            }
            if t.upset || matched && !matches!(rule.outcome, Outcome::Pass) && t.ends(&rule.outcome, phase) {
                t.upset = false;
                self.unfold(t, at);
            }
            if t.mode == Mode::Off {
                return Verdict::Pass;
            }
            if !matched {
                continue;
            }
            if rule.next != at {
                // Guards on the way there did not run.
                t.stale |= self.filter(t, i).guards.iter().any(|g| (at..rule.next).contains(&g.rule));
                at = rule.next;
            }
            match &rule.outcome {
                Outcome::Pass => {}
                Outcome::AllowPhase => return Verdict::Pass,
                Outcome::AllowRequest => {
                    t.resume = 3;
                    return Verdict::Pass;
                }
                Outcome::Allow => {
                    t.resume = 5;
                    return Verdict::Pass;
                }
                o if !t.ends(o, phase) => {}
                Outcome::Deny(status) => return Verdict::Deny(*status),
                Outcome::Drop => return Verdict::Drop,
                Outcome::Redirect(status, to) => {
                    let mut url = Vec::new();
                    t.expand(&self.program, to, &mut url);
                    return Verdict::Redirect(*status, url);
                }
            }
        }
    }

    /// The next rule of the phase from `at` that has something to check.
    fn next(&self, w: &mut Worker, t: &mut Inspection, filter: &Filter, phase: usize, at: usize) -> Option<usize> {
        if t.stale || t.scanned < t.values.len() {
            self.prepare(w, t, filter, phase, at);
        }
        let end = self.program.starts[phase];
        let mut word = at >> 6;
        let mut mask = !0u64 << (at & 63);
        while word << 6 < end {
            let wanted = filter.always.words()[word] | t.hits.rules.words()[word];
            let bits = wanted & t.active.words()[word] & !t.removed.words()[word] & mask;
            if bits != 0 {
                let i = (word << 6) + bits.trailing_zeros() as usize;
                return (i < end).then_some(i);
            }
            mask = !0;
            word += 1;
        }
        None
    }

    /// Works out which rules the guards leave, and shows them the values they have not seen.
    fn prepare(&self, w: &mut Worker, t: &mut Inspection, filter: &Filter, phase: usize, at: usize) {
        let starts = &self.program.starts;
        let last = if phase <= 2 { 2 } else { 5 };
        if t.stale {
            t.stale = false;
            t.active.clear();
            t.active.set_range(at..starts[last]);
            let mut from = at;
            for g in filter.guards.iter().filter(|g| g.rule >= at) {
                let value = t.slots[usize::from(g.slot)];
                let is_off = t.removed.has(g.rule) || t.hides(&self.program, g.rule, g.store, self.program.names.name(g.slot));
                if g.rule >= from && value != Data::None && !is_off && g.test.holds(t.as_number(value)) {
                    t.active.clear_range(g.rule + 1..g.next);
                    from = g.next;
                }
            }
        } else {
            t.active.clear_range(0..at);
        }
        let mut open = t.active.clone();
        open.remove(&t.removed);
        let mut fresh = open.clone();
        fresh.remove(&t.covered);
        t.covered.add(&open);
        let (seen, all) = (t.scanned, t.values.len());
        for (rules, values) in [(fresh, 0..seen), (open, seen..all)] {
            if !values.is_empty() && !rules.is_empty() {
                let view = w.views[usize::from(t.folded)][phase - 1].find(&rules);
                values.for_each(|v| filter.scan(t, self, v, view, &mut w.memo, &mut w.scratch));
            }
        }
        t.scanned = all;
    }

    /// Runs the first `links` of a rule. Returns whether all of them matched.
    pub(crate) fn run(&self, t: &mut Inspection, index: usize, rule: &Rule, links: usize, by_filter: bool) -> bool {
        t.matches.clear();
        let mut event = None;
        let mut fields = Vec::new();
        // The link whose matches the filter knows.
        let filtered = by_filter.then(|| if t.folded { self.fold.first[index] } else { 0 });
        for (n, link) in rule.links[..links].iter().enumerate() {
            let last = n + 1 == rule.links.len();
            let mut matched = false;
            let mut test = |t: &mut Inspection, item: Item| {
                if !self.test(t, link, item, rule.looks_back) {
                    return false;
                }
                matched = true;
                if rule.log {
                    t.note_field(&self.program, item, &mut fields);
                }
                if last && event.is_none() {
                    event = Some(self.describe(t, index, rule));
                }
                // One match settles a rule that ends the request.
                last && t.mode == Mode::On && !matches!(rule.outcome, Outcome::Pass)
            };
            if link.targets.is_empty() {
                test(t, Item { var: Var::Rule, name: Label::None, data: Data::None });
            } else if filtered == Some(n) {
                let mut at = t.hits.first[index];
                while at != NONE {
                    let Hit { value, text, next } = t.hits.list[at as usize];
                    at = next;
                    if let Some(item) = self.covered(t, index, link, value as usize) {
                        let text = text.unwrap_or_else(|| t.texts(&self.program, link, t.values[value as usize].data)[0]);
                        if test(t, Item { data: Data::Text(text), ..item }) {
                            break;
                        }
                    }
                }
            } else if n == 0 && !link.targets.iter().any(|t| t.count || t.var.is_live()) {
                'values: for v in 0..t.values.len() {
                    if let Some(item) = self.covered(t, index, link, v) {
                        for text in t.texts(&self.program, link, t.values[v].data) {
                            if test(t, Item { data: Data::Text(text), ..item }) {
                                break 'values;
                            }
                        }
                    }
                }
            } else {
                let mut items = std::mem::take(&mut t.items);
                items.clear();
                for target in &link.targets {
                    t.collect(&self.program, index, link, target, &mut items);
                }
                'items: for item in &items {
                    if link.pipeline.is_empty() {
                        if test(t, *item) {
                            break;
                        }
                        continue;
                    }
                    let data = t.text(item.data);
                    for text in t.texts(&self.program, link, data) {
                        if test(t, Item { data: Data::Text(text), ..*item }) {
                            break 'items;
                        }
                    }
                }
                t.items = items;
            }
            if !matched {
                return false;
            }
        }
        if let Some(severity) = rule.severity {
            t.highest_severity = t.highest_severity.min(severity);
        }
        if let Some(mut e) = event {
            let refuses = matches!(rule.outcome, Outcome::Deny(_) | Outcome::Drop | Outcome::Redirect(..));
            t.would_deny |= refuses;
            e.denies = t.mode == Mode::On && refuses;
            t.is_denied |= e.denies;
            if rule.log {
                e.fields = store(&mut t.arena, &fields);
                t.events.push(e);
            } else if rule.audit {
                t.quiet.push((t.events.len(), e));
            }
        }
        true
    }

    /// The first target of `link` that covers a value.
    fn covered(&self, t: &Inspection, rule: usize, link: &Link, value: usize) -> Option<Item> {
        let v = &t.values[value];
        if t.hides_value(&self.program, rule, v.data) {
            return None;
        }
        let name = &t.arena[v.name.range()];
        let target = link.covering(v.source, name).find(|target| !t.hides(&self.program, rule, target.var, name))?;
        Some(Item { var: target.var, name: Label::Text(v.name), data: Data::Text(v.data) })
    }

    /// Tests one item and, on a match, runs the actions that come with every match.
    fn test(&self, t: &mut Inspection, link: &Link, item: Item, keep: bool) -> bool {
        let program = &self.program;
        let mut captured: Vec<(usize, Vec<u8>)> = Vec::new();
        let matched = match (&link.operator, item.data) {
            (Operator::Always, _) => true,
            (Operator::Script(script), data) => t.run_script(self, script, data),
            (Operator::Inspect(helper), data) => {
                if t.trial {
                    return false;
                }
                let mut budget = std::mem::take(&mut t.inspections);
                let outcome = helper.rejects(t.bytes(data, &mut [0; 20]), &mut budget);
                t.inspections = budget;
                outcome
            }
            (Operator::GeoLookup, data) => {
                let Some(db) = &program.settings.geo else { return false };
                let ip = std::str::from_utf8(t.bytes(data, &mut [0; 20])).ok().and_then(|s| s.parse().ok());
                let values = ip.map(|ip| db.lookup(ip)).unwrap_or_default();
                for (slot, v, _) in program.names.iter().filter(|n| n.1 == Var::Geo) {
                    t.assign(v, Ok(slot), Data::None);
                }
                t.extra.retain(|(v, _, _)| *v != Var::Geo);
                let matched = !values.is_empty();
                for (key, value) in values {
                    let key = key.as_bytes().to_ascii_lowercase();
                    let slot = program.names.find(Var::Geo, &key).ok_or(key);
                    let value = store(&mut t.arena, value.as_bytes());
                    t.assign(Var::Geo, slot, Data::Text(value));
                }
                t.stale = true;
                matched
            }
            (Operator::Number(order, param), Data::Number(n)) => order.holds(n, t.param(program, param)),
            (operator, data) => {
                let mut digits = [0u8; 20];
                let value = t.bytes(data, &mut digits);
                let mut keep = |n: usize, s: &[u8]| captured.push((n, s.to_vec()));
                let capture: Option<&mut crate::operator::Capture> = if link.capture { Some(&mut keep) } else { None };
                match operator.checked(value, &|template, out| t.expand(program, template, out), capture) {
                    Ok(matched) => matched,
                    Err(limit) => {
                        t.regex_error = true;
                        t.regex_limit |= limit;
                        for key in [b"msc_pcre_error".as_slice(), b"msc_pcre_limits_exceeded"].into_iter().take(1 + usize::from(limit)) {
                            t.assign(Var::Tx, program.names.find(Var::Tx, key).ok_or_else(|| key.to_vec()), Data::Number(1));
                        }
                        t.stale = true;
                        return false;
                    }
                }
            }
        };
        if matched == link.negated {
            return false;
        }
        t.matched = Some(item);
        if keep {
            t.matches.push(item);
        }
        if !captured.is_empty() {
            t.slots[..Pattern::GROUPS].fill(Data::None);
            for (n, s) in captured {
                t.slots[n] = Data::Text(store(&mut t.arena, &s));
            }
            t.stale |= self.filter(t, t.rule).last_guard[..Pattern::GROUPS].iter().any(|g| *g > t.rule);
        }
        let mut others = link.remembers.iter().peekable();
        for (n, s) in link.sets.iter().enumerate() {
            while let Some((_, r)) = others.next_if(|(before, _)| *before <= n) {
                t.stale |= t.remember(self, r);
            }
            if let Some(slot) = t.set(self, s) {
                t.stale |= self.filter(t, t.rule).last_guard[usize::from(slot)] > t.rule;
            }
        }
        for (_, r) in others {
            t.stale |= t.remember(self, r);
        }
        for script in &link.exec {
            t.run_script(self, script, Data::None);
        }
        for (n, c) in link.controls.iter().enumerate() {
            t.control(program, link, n, c);
            if let Control::Remove(set) | Control::RemoveTargets(set, _) | Control::RemoveValue(set) = c {
                t.stale |= program.sets[*set].meets(&self.filter(t, t.rule).guard_rules);
            }
            t.upset |= t.folded && self.fold.is_upset_by(c);
        }
        true
    }

    fn describe(&self, t: &mut Inspection, index: usize, rule: &Rule) -> Event {
        let nothing = Span::default();
        if !rule.log && !rule.audit {
            return Event { rule: index, message: nothing, data: nothing, found: nothing, fields: nothing, piece: nothing, denies: false };
        }
        t.find_secrets(&self.program);
        let mut write = |template: &Template| {
            let mut buffer = std::mem::take(&mut t.buffer);
            buffer.clear();
            t.expand_for_log(&self.program, template, &mut buffer);
            buffer.truncate(LONGEST_MESSAGE);
            let span = store(&mut t.arena, &buffer);
            t.buffer = buffer;
            span
        };
        let (message, data) = (write(&rule.message), write(&rule.data));
        let found = if rule.audit { self.found(t, rule) } else { nothing };
        let piece = if rule.log { self.piece(t) } else { nothing };
        Event { rule: index, message, data, found, fields: nothing, piece, denies: false }
    }

    /// The place in the request at which a rule has matched just now, with a little of what stands around it. A cookie or a line of the
    /// head may be the key to an account, so of these there is none.
    fn piece(&self, t: &mut Inspection) -> Span {
        let Some(item) = t.matched.filter(|item| is_of_request(item.var) && !item.var.name().starts_with("REQUEST_COOKIES")) else {
            return Span::default();
        };
        if item.var == Var::RequestHeaders
            && !matches!(item.name, Label::Text(name) if t.arena[name.range()].eq_ignore_ascii_case(b"user-agent"))
        {
            return Span::default();
        }
        let mut digits = [0; 20];
        let value = t.shown(&self.program, item, &mut digits);
        // The value may be long, and the pattern says where in it to look.
        let hit = match t.slots.first() {
            Some(Data::Text(hit)) if hit.len() > 0 => memchr::memmem::find(&value, &t.arena[hit.range()]).unwrap_or(0),
            _ => 0,
        };
        let from = hit.saturating_sub(BEFORE);
        let mut piece = Vec::new();
        let concealed = t.concealed.iter().map(|s| &t.arena[s.range()]);
        secret::copy_without(&value[from..value.len().min(from + LONGEST_PIECE)], concealed, LONGEST_PIECE, &mut piece);
        store(&mut t.arena, &piece)
    }

    /// Says what the last link of a rule matched just now.
    fn found(&self, t: &mut Inspection, rule: &Rule) -> Span {
        let said = rule.links.last().and_then(|l| l.said.as_ref());
        let (Some((operator, param)), Some(item)) = (said, t.matched) else { return Span::default() };
        let (mut text, mut name) = (Vec::new(), Vec::new());
        t.expand_for_log(&self.program, param, &mut text);
        t.write_name(&self.program, item, &mut name);
        let found = audit::finding(operator, &text, &name, &t.shown(&self.program, item, &mut [0; 20]));
        store(&mut t.arena, &found)
    }
}

impl Link {
    /// The targets that a value of this source and name belongs to.
    pub(crate) fn covering(&self, source: Source, name: &[u8]) -> impl Iterator<Item = &Target> {
        self.targets.iter().filter(move |t| source.is(t.var) && picks(t, name) && !lists(&self.hidden, t.var, name))
    }
}

/// Whether the visitor has sent this, and no rule or server has made it. Only of such a part an exception can speak.
fn is_of_request(var: Var) -> bool {
    let name = var.name();
    ["ARGS", "REQUEST_", "FILES", "XML", "QUERY_STRING", "PATH_INFO", "MULTIPART_PART_HEADERS"].iter().any(|start| name.starts_with(start))
        && !name.ends_with("_SIZE")
}

fn lists(targets: &[Target], var: Var, name: &[u8]) -> bool {
    targets.iter().any(|t| t.var == var && picks(t, name))
}

fn is_slow(link: &Link) -> bool {
    let is_extended = |t: &Target| matches!(&t.pick, Some(Pick::Pattern(r) | Pick::Slots(r, _)) if r.extended());
    matches!(link.operator, Operator::Script(_) | Operator::Inspect(_) | Operator::Dynamic(..) | Operator::Bounded(_))
        || !link.exec.is_empty()
        || link.targets.iter().chain(&link.hidden).any(is_extended)
}

/// Whether the key of a target allows `name`.
fn picks(target: &Target, name: &[u8]) -> bool {
    match &target.pick {
        None => true,
        Some(Pick::Exact(k)) => name.eq_ignore_ascii_case(k),
        Some(Pick::Pattern(r) | Pick::Slots(r, _)) => r.is_match(name),
        Some(Pick::Slot(_)) => false,
    }
}

impl Inspection {
    /// Gets ready for the next request. With `folded`, it starts with the work that was done beforehand.
    pub(crate) fn reset(&mut self, f: &Firewall, folded: bool) {
        let p = &f.program;
        if self.arena.capacity() > KEPT {
            *self = Self { use_filter: self.use_filter, trial: self.trial, ..Self::default() };
        }
        (self.folded, self.upset, self.at, self.answered) = (folded, false, 0, false);
        self.values.clear();
        if folded {
            self.start_with(&f.fold);
        } else {
            self.arena.clear();
            self.slots.clear();
            self.slots.resize(p.names.len(), Data::None);
        }
        self.extra.clear();
        self.hits.reset(p.rules.len());
        self.removed.reset(p.rules.len());
        self.active.reset(p.rules.len());
        self.covered.reset(p.rules.len());
        self.forget_scans();
        self.hidden.clear();
        self.hidden_values.clear();
        self.hiding.clear();
        self.has_hidden.reset(p.rules.len());
        self.mode = p.settings.mode;
        (self.audit, self.parts) = (p.settings.audit.engine, p.settings.audit.parts);
        (self.sent, self.received) = (Vec::new(), Vec::new());
        self.concealed.clear();
        self.looked_at = 0;
        (self.content_type, self.head) = (Span::default(), Span::default());
        (self.arguments_left, self.arguments_size) = (p.settings.arguments, 0);
        self.processor = None;
        self.xml_arguments = p.settings.xml_arguments;
        self.force_body = false;
        self.request_body = p.settings.request_body;
        self.response_body = p.settings.response_body;
        self.response_fits = false;
        self.opened.clear();
        self.loose = false;
        self.work = 0;
        self.refused = None;
        self.body_length = 0;
        self.uploads.clear();
        self.inspections = Default::default();
        self.pattern_time = pattern::TIME;
        self.script_calls = 0;
        self.script_error = false;
        self.regex_error = false;
        self.regex_limit = false;
        self.body_error = None;
        self.multipart = multipart::Report::default();
        self.bad_url_encoding = false;
        self.highest_severity = 255;
        self.matched = None;
        self.matches.clear();
        self.events.clear();
        self.quiet.clear();
        (self.would_deny, self.is_denied) = (false, false);
        self.resume = 0;
        self.started = Instant::now();
    }

    /// Takes over what was worked out beforehand.
    pub(crate) fn start_with(&mut self, fold: &Fold) {
        self.arena.clear();
        self.arena.extend_from_slice(&fold.texts);
        self.slots.clear();
        self.slots.extend_from_slice(&fold.slots);
    }

    /// Another filter takes over, which has not seen any value yet.
    fn forget_scans(&mut self) {
        (self.scanned, self.stale) = (0, true);
        self.covered.clear();
    }

    /// Whether the request, or this phase of it, is over after a match.
    fn ends(&self, o: &Outcome, phase: usize) -> bool {
        match o {
            Outcome::Pass => false,
            Outcome::AllowPhase | Outcome::AllowRequest | Outcome::Allow => true,
            _ => self.mode != Mode::DetectionOnly && phase != 5,
        }
    }

    pub(crate) fn is_same(&self, a: Data, b: Data) -> bool {
        match (a, b) {
            (Data::Text(a), Data::Text(b)) => self.bytes_of(a) == self.bytes_of(b),
            _ => a == b,
        }
    }

    /// The value with its text moved to the end of `texts`.
    pub(crate) fn move_text(&self, d: Data, texts: &mut Vec<u8>) -> Data {
        if let Data::Text(s) = d { Data::Text(store(texts, self.bytes_of(s))) } else { d }
    }

    /// Whether the server has to hold the request until its body is here.
    pub fn wants_request_body(&self) -> bool {
        self.mode != Mode::Off && self.request_body
    }

    /// Whether the server has to hold the response until its body is here. Known after `response_head`.
    pub fn wants_response_body(&self) -> bool {
        self.mode != Mode::Off && self.response_body && self.response_fits
    }

    /// Refuses because of a limit and not because of a rule.
    fn refuse(&mut self, status: u16, reason: &'static str) -> Verdict {
        self.refused = Some(reason);
        Verdict::Deny(status)
    }

    pub(crate) fn bytes_of(&self, s: Span) -> &[u8] {
        &self.arena[s.range()]
    }

    fn add(&mut self, p: &Program, source: impl Into<Source>, name: &[u8], data: &[u8]) {
        let source = source.into();
        if !source.vars().meets(p.used) {
            return;
        }
        let name = store(&mut self.arena, name);
        let data = store(&mut self.arena, data);
        self.values.push(Value { source, name, data });
    }

    /// Adds a value, and its name as a value of its own.
    fn add_pair(&mut self, p: &Program, [values, names]: [Source; 2], name: &[u8], data: Option<&[u8]>) {
        let data = data.filter(|_| values.vars().meets(p.used));
        let wants_name = names.vars().meets(p.used);
        if data.is_none() && !wants_name {
            return;
        }
        let name = store(&mut self.arena, name);
        if let Some(data) = data {
            let data = store(&mut self.arena, data);
            self.values.push(Value { source: values, name, data });
        }
        if wants_name {
            self.values.push(Value { source: names, name, data: name });
        }
    }

    /// Adds an argument, if the request may have more. The name of a JSON object or array comes without a value.
    fn add_argument(&mut self, p: &Program, to: [Source; 2], name: &[u8], value: Option<&[u8]>) -> body::Result {
        if let Some(value) = value {
            self.arguments_left = self.arguments_left.checked_sub(1).ok_or(body::TOO_MANY)?;
            self.arguments_size += name.len() + value.len();
        }
        // a[b c]=1 is a list for PHP, and what stands in the brackets is a text like any other.
        if p.settings.reads_loosely {
            for key in keys(name) {
                self.add_pair(p, to, key, None);
            }
        }
        // Nobody sends a file in an address.
        if to != Source::BODY {
            self.add_pair(p, to, name, value);
            return Ok(());
        }
        let short = value.map(guess::without_files);
        self.text_left = self.text_left.checked_sub(short.as_ref().map_or(0, |short| short.len())).ok_or(body::TOO_BIG)?;
        self.add_pair(p, to, name, if p.reads_all { value } else { short.as_deref() });
        Ok(())
    }

    fn read_arguments(&mut self, p: &Program, text: &[u8], to: [Source; 2]) {
        let mut is_cut = false;
        let read = body::arguments(text, p.settings.separator, |name, value| {
            is_cut |= is_no_name(name);
            self.add_argument(p, to, name, Some(value))
        });
        match read {
            Ok(valid) => self.bad_url_encoding |= !valid,
            Err(e) => self.complain(e),
        }
        // /?<a onclick=b()> is one text, not a field with the name `<a onclick`. A page that shows its own address shows it whole.
        // JSON that arrives as a form is read as JSON already.
        if is_cut && p.settings.reads_loosely && memchr::memchr2(b'=', p.settings.separator, text).is_some() && !judge::is_json(text) {
            let mut whole = Vec::with_capacity(text.len());
            url_decode(text, &mut whole);
            self.add_pair(p, to, &whole, None);
        }
    }

    /// Notes why something cannot be inspected. The first reason counts.
    fn complain(&mut self, reason: &'static str) {
        self.body_error.get_or_insert(Cow::Borrowed(reason));
    }

    fn read_head(&mut self, p: &Program, r: &Request) {
        use Var::*;
        (self.client, self.server) = (r.client, r.server);
        if p.used.meets(VarSet::of(&[RemoteAddr, RemoteHost])) {
            let mut address = std::mem::take(&mut self.buffer);
            address.clear();
            write_address(r.client.ip(), &mut address);
            self.add(p, RemoteAddr, b"", &address);
            // A name would take a question to a DNS server.
            self.add(p, RemoteHost, b"", &address);
            self.buffer = address;
        }
        let line = [r.method, b" ", r.target, b" ", r.protocol].concat();
        self.add(p, RequestLine, b"", &line);
        self.add(p, RequestMethod, b"", r.method);
        self.add(p, RequestProtocol, b"", r.protocol);
        self.add(p, RequestUriRaw, b"", r.target);
        let uri = &origin_form(r.target, r.method)[..];
        self.add(p, RequestUri, b"", uri);
        let (path, query) = match memchr::memchr(b'?', uri) {
            Some(at) => (&uri[..at], &uri[at + 1..]),
            None => (uri, &uri[uri.len()..]),
        };
        // Decoded, as the backend will read it.
        let mut decoded = std::mem::take(&mut self.buffer);
        decoded.clear();
        percent_decode(path, &mut decoded);
        let path = &decoded[..];
        self.is_stored = matches!(r.method, b"PUT" | b"PATCH") && guess::names_a_file(path);
        self.is_program = p.settings.reads_loosely
            && matches!(r.method, b"PUT" | b"PATCH")
            && path.to_ascii_lowercase().windows(4).any(|part| part == b".php" || part == b".inc");
        self.add(p, RequestFilename, b"", path);
        self.add(p, PathInfo, b"", path);
        let base = path.iter().rposition(|b| matches!(b, b'/' | b'\\')).map_or(0, |n| n + 1);
        self.add(p, RequestBasename, b"", &path[base..]);
        self.buffer = decoded;
        self.add(p, QueryString, b"", query);
        self.read_arguments(p, query, Source::QUERY);
        let mut typed = false;
        for (name, value) in r.headers {
            let value = trim_blanks(value);
            self.add_pair(p, [RequestHeaders, RequestHeadersNames].map(Source::from), name, Some(value));
            let is = |other: &[u8]| name.len() == other.len() && name.eq_ignore_ascii_case(other);
            if is(b"cookie") {
                let to = [RequestCookies, RequestCookiesNames].map(Source::from);
                let mut is_cut = false;
                body::cookies(value, |name, value| {
                    is_cut |= is_no_name(name) || value.windows(2).any(|pair| pair[0] == b'<' && pair[1].is_ascii_alphabetic());
                    self.add_pair(p, to, name, Some(value));
                });
                // A tag with a `;` in it. Programs that show or keep this header take it whole.
                if is_cut && p.settings.reads_loosely {
                    self.add_pair(p, to, value, None);
                }
            } else if is(b"content-type") {
                // The application may read either of two, so neither hides the other.
                if typed {
                    self.complain("More than one Content-Type header.");
                }
                let kind = processor(value);
                if kind.is_some() || !typed {
                    self.content_type = store(&mut self.arena, value);
                    self.processor = kind;
                }
                typed = true;
            } else if is(b"host") {
                // As a server compares it to choose a site.
                let end = if value.starts_with(b"[") { memchr::memchr(b']', value).map(|n| n + 1) } else { memchr::memchr(b':', value) };
                let host = &value[..end.unwrap_or(value.len())];
                let host = &host[..host.iter().rposition(|b| *b != b'.').map_or(0, |n| n + 1)];
                let from = self.arena.len();
                self.add(p, ServerName, b"", host);
                self.arena[from..].make_ascii_lowercase();
            }
        }
        // Few rules ask for these, so the loop above does not look for them.
        if p.used.meets(VarSet::of(&[AuthType, RemoteUser])) {
            self.read_login(p, r.headers);
        }
        if p.used.meets(VarSet::of(&[FullRequest, FullRequestLength])) {
            let mut head = [&line[..], b"\n\n"].concat();
            for (name, value) in r.headers {
                head.extend_from_slice(&[name, &b": "[..], trim_blanks(value), b"\n"].concat());
            }
            head.push(b'\n');
            self.head = store(&mut self.arena, &head);
        }
    }

    /// Adds the kind of login and the name in it. The application may read either of two headers, so both count.
    fn read_login(&mut self, p: &Program, headers: &[(&[u8], &[u8])]) {
        for (_, value) in headers.iter().filter(|h| h.0.eq_ignore_ascii_case(b"authorization")) {
            let value = trim_blanks(value);
            let (kind, login) = value.split_at(value.iter().position(|b| matches!(b, b' ' | b'\t')).unwrap_or(value.len()));
            self.add(p, Var::AuthType, b"", kind);
            if kind.eq_ignore_ascii_case(b"basic") {
                let mut text = Vec::new();
                base64_decode(login, false, &mut text);
                if let Some(end) = memchr::memchr(b':', &text) {
                    self.add(p, Var::RemoteUser, b"", &text[..end]);
                }
            }
        }
    }

    /// Adds the request as one text. `body` is what the rules see of it.
    fn join_request(&mut self, p: &Program, body: &[u8]) {
        if p.used.has(Var::FullRequestLength) {
            self.add(p, Var::FullRequestLength, b"", (self.head.len() + body.len()).to_string().as_bytes());
        }
        if p.used.has(Var::FullRequest) {
            let text = [&self.arena[self.head.range()], body].concat();
            self.add(p, Var::FullRequest, b"", &text);
        }
    }

    fn find(&self, var: Var, name: Option<&[u8]>) -> Option<Span> {
        let fits = |v: &&Value| v.source.is(var) && name.is_none_or(|n| self.arena[v.name.range()].eq_ignore_ascii_case(n));
        self.values.iter().find(fits).map(|v| v.data)
    }

    /// Whether this is a text in which the rules look for values, or could be one behind a lot of blanks.
    fn reads(&self, body: &[u8]) -> bool {
        let is_blank = || body.iter().take(4096).all(|byte| guess::is_blank(*byte));
        self.processor.is_some()
            || is_blank()
            || guess::guess(body, !self.content_type.range().is_empty()) != Guess::Nothing
            || self.is_one_value(body)
    }

    /// Whether somebody sends this text to an application that reads it as it is, and not as a file to keep.
    fn is_one_value(&self, body: &[u8]) -> bool {
        !self.is_stored && (guess::is_text(body) || guess::is_nearly_text(body))
    }

    fn read_body(&mut self, p: &Program, body: &[u8]) {
        use Var::*;
        self.body_length = body.len();
        if body.is_empty() {
            return;
        }
        let limit = p.settings.request_limit_without_files;
        self.text_left = limit;
        let whole = body;
        let body = &body[..body.len().min(limit)];
        // Of JSON and of forms with files only the texts count, and a file may be a part of them. What comes without a name for its form is
        // measured where it is read, because it may be a file as well.
        let is_whole = match self.processor {
            Some(Processor::Multipart) => true,
            Some(Processor::Json) if !p.settings.has_own_limit => true,
            Some(_) => whole.len() <= limit,
            None => true,
        };
        if !is_whole {
            self.complain(body::TOO_BIG);
        }
        // A program that ignores the type finds something else in a body that only claims to come in envelopes.
        let is_in_envelopes = self.processor == Some(Processor::Json) && self.names_envelopes() && self.read_envelopes(p, whole);
        let error = match self.processor {
            _ if is_in_envelopes => None,
            Some(Processor::UrlEncoded) => {
                self.read_form(p, body);
                None
            }
            Some(Processor::Json) => {
                let text = guess::in_utf8(whole);
                let each = &mut |name: &[u8], value: Option<&[u8]>| self.add_argument(p, Source::BODY, name, value);
                match json::parse_all(&text, p.settings.json_depth, p.reads_all, each) {
                    // Some send a message or a packed document as JSON, and some applications read JSON in a looser way. So what is left is
                    // one value.
                    Err((why, at)) if p.settings.reads_loosely && !json::is_too_much(why) => {
                        let first = text.iter().find(|byte| !guess::is_blank(**byte));
                        let begins = matches!(first, Some(b'{' | b'[' | b'"'));
                        if !begins {
                            self.read_form_in_noise(p, whole);
                            // Encrypted bytes, for example. Under any other type they are no text either.
                            if !self.is_one_value(whole) {
                                return;
                            }
                        }
                        let rest = &text[if begins { at } else { 0 }..];
                        let is_inside = first == Some(&b'{') && !rest.starts_with(b"{");
                        self.add_argument(
                            p,
                            Source::BODY,
                            b"json",
                            Some(&if is_inside { Cow::Owned([b"{", rest].concat()) } else { Cow::Borrowed(rest) }),
                        )
                        .err()
                    }
                    result => result.err().map(|(why, _)| why),
                }
            }
            Some(Processor::Xml) => {
                let body = &*if p.settings.reads_loosely { xml::in_version_1_0(body) } else { body.into() };
                let mut text = Vec::new();
                let mode = self.xml_arguments;
                let result = xml::parse_with(body, 512, &mut text, mode, &mut |var, name, value| {
                    if var == ArgsPost {
                        return self.add_argument(p, Source::BODY, name, Some(value));
                    }
                    self.add(p, var, name, value);
                    Ok(())
                });
                if mode != xml::Mode::OnlyArgs {
                    self.add(p, Xml, b"", &guess::in_utf8(body));
                }
                if let Err(reason) = result {
                    self.body_error.get_or_insert(reason);
                } else if mode != xml::Mode::OnlyArgs {
                    self.add(p, XmlText, b"", &text);
                    if let Err(e) = crate::body::path::select(&p.settings.paths, body, |key, v| self.add(p, XmlPath, key, v)) {
                        self.complain(e);
                    }
                }
                None
            }
            Some(Processor::Multipart) => {
                let kind = self.arena[self.content_type.range()].to_vec();
                let s = &p.settings;
                // Without a line that parts it nobody can read a form in it.
                if s.reads_loosely
                    && !kind.to_ascii_lowercase().windows(8).any(|w| w == b"boundary")
                    && !whole.trim_ascii_start().starts_with(b"--")
                {
                    // An object for a program needs no form around it.
                    self.add(p, RequestBody, b"", &whole[..whole.len().min(64)]);
                    return self.read_unnamed(p, b"text/plain", whole, true);
                }
                self.multipart = multipart::parse_with(&kind, whole, limit, s.upload_limit, s.reads_loosely, &mut |var, name, value| {
                    if var == FilesTmpContent {
                        if !s.save_uploads && !s.keep_uploads {
                            // What a file is stands at its beginning.
                            if s.reads_loosely {
                                self.add(p, var, name, &value[..value.len().min(BEGINNING)]);
                            }
                            return Ok(());
                        }
                        if p.used.has(FilesTmpNames) || s.keep_uploads {
                            use std::os::unix::{ffi::OsStrExt, fs::PermissionsExt};
                            let mut file = tempfile::Builder::new()
                                .prefix("jetgate-")
                                .tempfile_in(&s.upload_dir)
                                .map_err(|_| "Cannot create an upload. Check SecUploadDir and its permissions")?;
                            file.write_all(value)
                                .and_then(|()| file.as_file().set_permissions(std::fs::Permissions::from_mode(s.upload_mode)))
                                .map_err(|_| "Cannot save an upload. Check free space and SecUploadFileMode")?;
                            self.add(p, FilesTmpNames, name, file.path().as_os_str().as_bytes());
                            if s.keep_uploads {
                                file.keep().map_err(|_| "Cannot keep an upload. Check SecUploadDir")?;
                            } else {
                                self.uploads.push(file.into());
                            }
                        }
                    }
                    if var == ArgsPost {
                        return self.add_argument(p, Source::BODY, name, Some(value));
                    }
                    self.add(p, var, name, value);
                    Ok(())
                });
                if self.multipart.file_names_differ {
                    self.slots[usize::from(Names::MISMATCH)] = Data::Number(1);
                    self.stale = true;
                }
                self.multipart.error
            }
            None => {
                if self.force_body || self.is_program {
                    self.add(p, RequestBody, b"", body);
                } else if p.settings.reads_loosely {
                    // What a file is stands at its beginning, and an upload may be long.
                    self.add(p, RequestBody, b"", &body[..body.len().min(64)]);
                }
                let kind = self.arena[self.content_type.range()].to_vec();
                if media_type(&kind).eq_ignore_ascii_case(b"application/graphql") {
                    self.add_argument(p, Source::BODY, b"query", Some(whole)).err()
                } else {
                    self.read_unnamed(p, &kind, whole, true);
                    None
                }
            }
        };
        if let Some(e) = error {
            self.complain(e);
        }
    }

    fn read_form(&mut self, p: &Program, body: &[u8]) {
        self.add(p, Var::RequestBody, b"", body);
        self.read_arguments(p, body, Source::BODY);
        // Some send JSON and forget to say so, and some applications read it all the same.
        match guess::guess(body, true) {
            Guess::Json(text) => _ = self.read_loose_json(p, &text, false),
            // The same with XML. In UTF-16 and the like it is noise for whoever looks for a form, so there every mistake counts.
            _ if p.settings.reads_loosely && xml::begins(body) => match self.read_document(p, body) {
                Err(_) if xml::opens_files(body) => self.complain(xml::OPENS_FILES),
                Err(why) if !xml::is_in_ascii(body) => self.complain(why),
                _ => {}
            },
            _ => {}
        }
    }

    /// Reads XML that nobody has announced.
    fn read_document(&mut self, p: &Program, body: &[u8]) -> body::Result {
        let body = &*if p.settings.reads_loosely { xml::in_version_1_0(body) } else { body.into() };
        let (mut text, mode) = (Vec::new(), self.xml_arguments);
        xml::parse_with(body, 512, &mut text, mode, &mut |var, name, value| {
            if var == Var::ArgsPost {
                return self.add_argument(p, Source::BODY, name, Some(value));
            }
            self.add(p, var, name, value);
            Ok(())
        })
        .map_err(|why| match why {
            Cow::Borrowed(why) => why,
            Cow::Owned(_) => "XML: unknown entity",
        })?;
        self.add(p, Var::Xml, b"", &guess::in_utf8(body));
        self.add(p, Var::XmlText, b"", &text);
        Ok(())
    }

    /// Reads the bytes of a packed body as an application does that never asks whether it is packed. For most of them these are noise. But
    /// whoever reads a form finds its values anywhere in it, and some bytes are a document as well as a packed one.
    fn read_packed(&mut self, p: &Program, bytes: &[u8]) {
        match self.processor {
            Some(Processor::UrlEncoded) if bytes.len() > p.settings.request_limit_without_files => self.complain(body::TOO_BIG),
            Some(Processor::UrlEncoded) => self.read_form(p, bytes),
            Some(Processor::Multipart) => self.complain("Multipart: the body is packed. Most applications read one without unpacking it."),
            _ => {
                let kind = self.arena[self.content_type.range()].to_vec();
                self.read_unnamed(p, &kind, bytes, true);
            }
        }
    }

    /// Reads what an application could find in a body of this type, for which no rule has named a way to read it. A body that is not what it
    /// looks like is no mistake here: a picture stays a picture.
    fn read_unnamed(&mut self, p: &Program, kind: &[u8], body: &[u8], is_outside: bool) {
        let is = |start: &[u8]| kind.get(..start.len()).is_some_and(|c| c.eq_ignore_ascii_case(start));
        if is(b"multipart/") {
            // The parts of a request for several things at once, or a file with what is to be known about it.
            let parts = if is_outside { guess::parts(kind, body) } else { Vec::new() };
            // Whoever expects JSON or a form does not ask for the type and knows no parts.
            if is_outside && (parts.is_empty() || matches!(guess::guess(body, true), Guess::Json(_) | Guess::Xml)) {
                return self.read_unnamed(p, b"text/plain", body, true);
            }
            for (head, content) in &parts {
                let name = guess::parameter(head, b"name").filter(|_| guess::parameter(head, b"filename").is_none());
                if let Some(name) = name {
                    let content = content.strip_suffix(b"\n").unwrap_or(content);
                    let content = content.strip_suffix(b"\r").unwrap_or(content);
                    if let Err(e) = self.add_argument(p, Source::BODY, name, Some(content)) {
                        self.complain(e);
                    }
                }
                self.read_unnamed(p, b"", content, false);
                self.read_inner_request(p, content);
            }
            if is_outside {
                self.read_form_in_noise(p, &guess::with_heads_in_line(body, &parts));
            }
            return;
        }
        let limit = p.settings.request_limit_without_files;
        if p.settings.reads_loosely
            && media_type(kind).eq_ignore_ascii_case(b"text/x-gwt-rpc")
            && body.len() <= limit
            && let Some(texts) = guess::texts_of_gwt(body)
        {
            for (n, text) in texts.iter().enumerate() {
                if let Err(e) = self.add_argument(p, Source::BODY, format!("gwt.{n}").as_bytes(), Some(text)) {
                    return self.complain(e);
                }
            }
            return;
        }
        match guess::guess(body, !kind.is_empty()) {
            Guess::Json(_) | Guess::Xml if p.settings.reads_loosely && body.len() > limit && !guess::begins_well(body) => {
                if is_outside {
                    self.read_text(p, body);
                }
            }
            Guess::Json(text) => _ = self.read_loose_json(p, &text, is_outside),
            Guess::Xml if body.len() > limit => self.complain(body::TOO_BIG),
            Guess::Xml => match self.read_document(p, body) {
                Ok(()) => {}
                // An application that opens such an entity reads a file of the machine. A drawing may declare names of its own.
                Err(_) if xml::opens_files(body) => self.complain(xml::OPENS_FILES),
                Err(_) if is_outside => self.read_text(p, body),
                Err(_) => {}
            },
            Guess::Form if body.len() > limit => self.complain(body::TOO_BIG),
            Guess::Form => self.read_arguments(p, body, Source::BODY),
            Guess::Nothing if is_outside => self.read_text(p, body),
            // A part of several is a file if it has no name.
            Guess::Nothing => {}
        }
    }

    /// A text in no form that is known here. An application that reads it reads it as it is, so it is one value.
    fn read_text(&mut self, p: &Program, body: &[u8]) {
        if !self.is_one_value(body) {
            return self.read_form_in_noise(p, body);
        }
        if body.len() > p.settings.request_limit_without_files {
            return self.complain(body::TOO_BIG);
        }
        let text = guess::in_utf8(body);
        // The first bytes speak of UTF-16 or UTF-32. Whoever takes any body for a form does not look at them.
        if matches!(text, Cow::Owned(_)) {
            self.read_form_in_noise(p, body);
        }
        for text in guess::texts(&text) {
            if let Err(e) = self.add_argument(p, Source::BODY, b"request_body", Some(text)) {
                return self.complain(e);
            }
        }
    }

    /// Reads the parts of a form in a body that is none, for the applications that take whatever comes for one.
    fn read_form_in_noise(&mut self, p: &Program, body: &[u8]) {
        if !self.is_stored {
            guess::form_in_noise(body).for_each(|part| self.read_arguments(p, part, Source::BODY));
        }
    }

    /// A whole request as a part of another one: the values behind its address, and its body.
    fn read_inner_request(&mut self, p: &Program, text: &[u8]) {
        let (head, body) = guess::split_head(text.trim_ascii_start());
        let mut words = head.split(|byte| *byte == b'\n').next().unwrap_or_default().split(|byte| *byte == b' ');
        let (Some(_), Some(target), Some(version)) = (words.next(), words.next(), words.next()) else { return };
        if version.starts_with(b"HTTP/") {
            if let Some(at) = memchr::memchr(b'?', target) {
                self.read_arguments(p, &target[at + 1..], Source::BODY);
            }
            self.read_unnamed(p, b"", body, false);
        }
    }

    /// Whether programs send files in base64 where this value stood: in JSON and XML, not in an address, a cookie, a header or a form.
    pub(crate) fn holds_files(&self, value: usize) -> bool {
        let Value { source, name, .. } = self.values[value];
        source.is(Var::XmlText) || source.is(Var::XmlAttributes) || source == Source::BODY[0] && self.bytes_of(name).starts_with(b"json.")
    }

    /// Reads JSON that nobody has announced. Some applications read the beginning of a text that is not JSON to its end, or JSON in a looser
    /// way than this, so what follows is one value. Returns whether all of it is JSON.
    fn read_loose_json(&mut self, p: &Program, text: &[u8], is_outside: bool) -> bool {
        let each = &mut |name: &[u8], value: Option<&[u8]>| self.add_argument(p, Source::BODY, name, value);
        let Err((why, at)) = json::parse_all(text, p.settings.json_depth, p.reads_all, each) else { return true };
        if json::is_too_much(why) {
            self.complain(why);
            return true;
        }
        if text.starts_with(b"{") && !text.starts_with(b"{{") && !text.starts_with(b"{\\") {
            let rest = &text[at..];
            // With its bracket the engine sees that programs could read what is left as an object.
            let rest: Cow<[u8]> =
                if p.settings.reads_loosely && !rest.starts_with(b"{") { [b"{", rest].concat().into() } else { rest.into() };
            if let Err(e) = self.add_argument(p, Source::BODY, b"json", Some(&rest)) {
                self.complain(e);
            }
        } else if is_outside {
            self.read_text(p, text);
        }
        false
    }

    /// Whether the type says that messages in JSON come in envelopes, as Connect and gRPC have them.
    fn names_envelopes(&self) -> bool {
        let kind = self.bytes_of(self.content_type);
        [&b"application/connect+"[..], b"application/grpc"].iter().any(|start| kind.starts_with(start))
    }

    /// Reads messages in envelopes: a sign, the length in four bytes, and the document. Returns whether the body is made of them and of
    /// nothing else. Otherwise it is read as if its type said only JSON.
    fn read_envelopes(&mut self, p: &Program, body: &[u8]) -> bool {
        let (mut rest, mut is_right) = (body, true);
        // The first bit says that the message is packed, the second and the last one that it is the end.
        while let [sign, a, b, c, d, more @ ..] = rest
            && sign & !0x83 == 0
        {
            let length = u32::from_be_bytes([*a, *b, *c, *d]) as usize;
            let (message, next) = more.split_at(more.len().min(length));
            is_right &= message.len() == length;
            // What is packed is no text, whatever its sign says.
            if sign & 1 == 0 || guess::is_text(message) {
                is_right &= message.is_empty() || self.read_loose_json(p, message, true);
            }
            rest = next;
        }
        if !rest.is_empty() && rest.len() < body.len() {
            self.read_loose_json(p, rest, true);
        }
        is_right && rest.is_empty()
    }

    /// The length stays 0. The rules take a body with a length for one that came over HTTP, which has to say of what type it is.
    fn read_message(&mut self, p: &Program, content: &[u8]) {
        let depth = p.settings.json_depth;
        if let Err(e) = message::parse(content, depth, p.reads_all, &mut |name, value| self.add_argument(p, Source::BODY, name, value)) {
            self.complain(e);
        }
    }

    fn read_response(&mut self, p: &Program, protocol: &[u8], status: u16, headers: &[(&[u8], &[u8])]) {
        use Var::*;
        self.add(p, ResponseProtocol, b"", protocol);
        self.add(p, ResponseStatus, b"", status.to_string().as_bytes());
        let is_type = |name: &[u8]| name.eq_ignore_ascii_case(b"content-type");
        for (name, value) in headers {
            let value = trim_blanks(value);
            self.add_pair(p, [ResponseHeaders, ResponseHeadersNames].map(Source::from), name, Some(value));
            if is_type(name) {
                self.add(p, ResponseContentType, b"", media_type(value));
            }
        }
        self.response_fits = p.settings.reads_response(headers.iter().filter(|(name, _)| is_type(name)).map(|(_, value)| *value));
    }

    /// Writes the texts an operator has to see: the value after all transformations, or after each one.
    fn texts(&mut self, p: &Program, link: &Link, data: Span) -> Vec<Span> {
        let mut all = vec![data];
        for step in &link.pipeline {
            let last = all[all.len() - 1];
            let next = self.apply(p, *step, last);
            if next != last {
                all.push(next);
            }
        }
        if link.every_step { all } else { all.split_off(all.len() - 1) }
    }

    /// Transforms a text. The same span comes back when nothing changed.
    pub(crate) fn apply(&mut self, p: &Program, step: Transform, data: Span) -> Span {
        self.buffer.clear();
        step.apply(&self.arena[data.range()], &mut self.buffer, p.settings.unicode.as_ref());
        if self.buffer == self.arena[data.range()] {
            return data;
        }
        store(&mut self.arena, &self.buffer)
    }

    /// Whether this request hides the variable from the rule. What a rule hides from itself comes too late for it.
    fn hides(&self, p: &Program, rule: usize, var: Var, name: &[u8]) -> bool {
        self.has_hidden.has(rule)
            && self.hidden.iter().any(|(r, l, c)| match &p.rules[*r as usize].links[usize::from(*l)].controls[usize::from(*c)] {
                Control::RemoveTargets(set, list) => *r as usize != rule && p.sets[*set].has(rule) && lists(list, var, name),
                _ => false,
            })
    }

    /// Whether a rule has found out that this very value is harmless for `rule`.
    fn hides_value(&self, p: &Program, rule: usize, value: Span) -> bool {
        self.hiding.iter().any(|set| p.sets[*set].has(rule) && self.hidden_values.contains(&(*set, value)))
    }

    fn is_hidden(&self, p: &Program, rule: usize, link: &Link, var: Var, name: &[u8]) -> bool {
        lists(&link.hidden, var, name) || self.hides(p, rule, var, name)
    }

    /// Whether a quick test says that its rule does not match.
    fn fails(&self, q: &Quick) -> bool {
        let count = |on: &dyn Fn(&Value) -> bool| self.values.iter().filter(|v| on(v)).count() as i64;
        let n = match &q.what {
            _ if self.has_hidden.has(q.rule) => return false,
            What::Slot(s) if self.slots[usize::from(*s)] == Data::None => return true,
            What::Slot(s) => self.as_number(self.slots[usize::from(*s)]),
            What::IsSet(s) => i64::from(self.slots[usize::from(*s)] != Data::None),
            What::Count(var, None) => count(&|v| v.source.is(*var)),
            What::Count(var, Some(name)) => count(&|v| v.source.is(*var) && self.arena[v.name.range()].eq_ignore_ascii_case(name)),
            What::Live(var) => match self.live_number(*var) {
                Some(n) => n,
                None => return false,
            },
        };
        !q.test.holds(n)
    }

    /// Adds everything `target` stands for to `out`.
    fn collect(&mut self, p: &Program, rule: usize, link: &Link, target: &Target, out: &mut Vec<Item>) {
        let var = target.var;
        let from = out.len();
        let guarded = !link.hidden.is_empty() || self.has_hidden.has(rule);
        if var.is_store() {
            let mut slot = |i: u16| {
                let data = self.slots[usize::from(i)];
                if data != Data::None && !(guarded && self.is_hidden(p, rule, link, var, p.names.name(i))) {
                    out.push(Item { var, name: Label::Slot(i), data });
                }
            };
            match &target.pick {
                Some(Pick::Slot(i)) => slot(*i),
                Some(Pick::Slots(_, list)) => list.iter().for_each(|i| slot(*i)),
                _ => p.names.iter().filter(|n| n.1 == var).for_each(|n| slot(n.0)),
            }
            for (store, name, data) in &self.extra {
                let text = &self.arena[name.range()];
                let fits = *store == var && !matches!(target.pick, Some(Pick::Slot(_))) && picks(target, text);
                if fits && !(guarded && self.is_hidden(p, rule, link, var, text)) {
                    out.push(Item { var, name: Label::Text(*name), data: *data });
                }
            }
        } else if var == Var::Rule {
            for key in ["id", "rev", "ver", "severity", "msg", "logdata"] {
                if picks(target, key.as_bytes()) {
                    let mut value = Vec::new();
                    self.rule_value(p, key.as_bytes(), &mut value);
                    if !value.is_empty() {
                        let name = Label::Text(store(&mut self.arena, key.as_bytes()));
                        out.push(Item { var, name, data: Data::Text(store(&mut self.arena, &value)) });
                    }
                }
            }
        } else if matches!(var, Var::MatchedVars | Var::MatchedVarsNames) {
            for i in 0..self.matches.len() {
                let m = self.matches[i];
                self.buffer.clear();
                let mut name = std::mem::take(&mut self.buffer);
                self.write_name(p, m, &mut name);
                let name = store(&mut self.arena, &name);
                let data = if var == Var::MatchedVars { m.data } else { Data::Text(name) };
                if picks(target, &self.arena[name.range()]) {
                    out.push(Item { var, name: Label::Text(name), data });
                }
            }
        } else if var.is_live() {
            let data = self.live(p, var);
            if data != Data::None {
                out.push(Item { var, name: Label::None, data });
            }
        } else {
            for v in self.values.iter().filter(|v| v.source.is(var)) {
                let name = &self.arena[v.name.range()];
                if picks(target, name) && !(guarded && (self.is_hidden(p, rule, link, var, name) || self.hides_value(p, rule, v.data))) {
                    out.push(Item { var, name: Label::Text(v.name), data: Data::Text(v.data) });
                }
            }
        }
        if target.count {
            let n = out.len() - from;
            out.truncate(from);
            out.push(Item { var, name: Label::None, data: Data::Number(n as i64) });
        }
    }

    /// The value of a variable that is worked out on demand.
    fn live(&mut self, p: &Program, var: Var) -> Data {
        match (var, self.matched) {
            (Var::MatchedVar, m) => return m.map_or(Data::None, |m| m.data),
            (Var::MatchedVarName, None) => return Data::None,
            _ => {}
        }
        if let Some(n) = self.live_number(var) {
            return Data::Number(n);
        }
        let mut text = Vec::new();
        self.live_text(p, var, &mut text);
        Data::Text(store(&mut self.arena, &text))
    }

    fn live_number(&self, var: Var) -> Option<i64> {
        use Var::*;
        Some(match var {
            ArgsCombinedSize => self.arguments_size as i64,
            FilesCombinedSize => self.multipart.files_size as i64,
            Duration => self.started.elapsed().as_micros() as i64,
            HighestSeverity => i64::from(self.highest_severity),
            RemotePort => i64::from(self.client.port()),
            ServerPort => i64::from(self.server.port()),
            TimeEpoch => now().as_secs() as i64,
            ReqbodyError | ReqbodyProcessorError => i64::from(self.body_error.is_some()),
            RequestBodyLength => self.body_length as i64,
            UrlencodedError => i64::from(self.bad_url_encoding),
            // Patterns run in linear time and have no limit to hit.
            MscPcreError => i64::from(self.regex_error),
            MscPcreLimitsExceeded => i64::from(self.regex_limit),
            MultipartStrictError => i64::from(self.multipart.is_strict_error()),
            MultipartUnmatchedBoundary => i64::from(self.multipart.unmatched_boundary),
            v if v.name().starts_with("MULTIPART_") => i64::from(self.multipart.flags.has(v)),
            _ => return None,
        })
    }

    fn live_text(&self, p: &Program, var: Var, out: &mut Vec<u8>) {
        match var {
            Var::MatchedVar => out.extend_from_slice(self.bytes(self.matched.map_or(Data::None, |m| m.data), &mut [0; 20])),
            Var::MatchedVarName => {
                if let Some(m) = self.matched {
                    self.write_name(p, m, out);
                }
            }
            Var::ModsecBuild => out.extend_from_slice(BUILD),
            Var::ReqbodyErrorMsg | Var::ReqbodyProcessorErrorMsg => {
                let error = self.body_error.as_deref().unwrap_or_default();
                // Rules written for ModSecurity 3 look for the reader twice: `JSON parsing error: JSON: ...`.
                if let Some((reader, _)) = error.split_once(": ") {
                    out.extend_from_slice(reader.as_bytes());
                    out.extend_from_slice(b" parsing error: ");
                }
                out.extend_from_slice(error.as_bytes());
            }
            Var::ReqbodyProcessor => out.extend_from_slice(self.processor.map_or("", Processor::name).as_bytes()),
            Var::ServerAddr => out.extend_from_slice(self.server.ip().to_string().as_bytes()),
            Var::Time | Var::TimeDay | Var::TimeHour | Var::TimeMin | Var::TimeMon | Var::TimeSec | Var::TimeWday | Var::TimeYear => {
                let utc = now().as_secs();
                out.extend_from_slice(time(var, utc as i64 + (p.settings.local_offset)(utc)).as_bytes());
            }
            Var::UniqueId => out.extend_from_slice(format!("{:x}{:04x}", now().as_nanos(), self.client.port()).as_bytes()),
            Var::WebAppId => out.extend_from_slice(p.settings.web_app_id.as_bytes()),
            _ => {}
        }
    }

    fn run_script(&mut self, f: &Firewall, script: &crate::script::Script, data: Data) -> bool {
        if self.script_error {
            return false;
        }
        self.script_error = true;
        if self.script_calls >= 32 {
            return false;
        }
        self.script_calls += 1;
        let p = &f.program;
        let mut vars = Vec::new();
        let mut budget = 4 << 20;
        let mut add = |v: Var, key: &[u8], data: Data| {
            if data == Data::None {
                return true;
            }
            let mut digits = [0; 20];
            let value = self.bytes(data, &mut digits);
            let cost = key.len() + value.len() + 64;
            if cost > budget {
                return false;
            }
            budget -= cost;
            let mut name = v.name().to_owned();
            if !key.is_empty() {
                name.push('.');
                name.push_str(&String::from_utf8_lossy(key));
            }
            vars.push((name, value.to_vec()));
            true
        };
        for v in &self.values {
            for i in v.source.vars().indices() {
                if !add(Var::ALL[i], self.bytes_of(v.name), Data::Text(v.data)) {
                    return false;
                }
            }
        }
        for (i, v, key) in p.names.iter() {
            if !add(v, key, self.slots[usize::from(i)]) {
                return false;
            }
        }
        for (v, key, data) in &self.extra {
            if !add(*v, self.bytes_of(*key), *data) {
                return false;
            }
        }
        let mut digits = [0; 20];
        let arg = self.bytes(data, &mut digits);
        let file = self
            .values
            .iter()
            .filter(|v| v.source.is(Var::FilesTmpNames))
            .position(|v| self.bytes_of(v.data) == arg)
            .and_then(|n| self.values.iter().filter(|v| v.source.is(Var::FilesTmpContent)).nth(n))
            .map(|v| self.bytes_of(v.data));
        let Ok((matched, changes)) = script.run(arg, file, vars) else { return false };
        self.script_error = false;
        for (name, value) in changes {
            let Some((collection, key)) = name.split_once('.') else { continue };
            let Some(store) = Var::parse(collection) else { continue };
            let literal = |v: Vec<u8>| Template(vec![Piece::Text(v.into())]);
            let set = SetVar { store, name: Name::Template(literal(key.as_bytes().to_vec())), change: Change::Set(literal(value)) };
            self.set(f, &set);
            self.stale = true;
        }
        matched
    }

    /// Changes a variable. Returns its slot if it has one.
    /// The slot of a variable, or its name if no rule spells it out.
    fn place_of(&self, p: &Program, var: Var, name: &Name) -> Result<u16, Vec<u8>> {
        match name {
            Name::Slot(i) => Ok(*i),
            Name::Template(t) => {
                let mut name = Vec::new();
                self.expand(p, t, &mut name);
                name.make_ascii_lowercase();
                p.names.find(var, &name).ok_or(name)
            }
        }
    }

    /// Sets a variable for the rules of this request.
    fn assign(&mut self, var: Var, place: Result<u16, Vec<u8>>, new: Data) -> Option<u16> {
        match place {
            Ok(i) => {
                self.slots[usize::from(i)] = new;
                Some(i)
            }
            Err(name) => {
                self.extra.retain(|e| !(e.0 == var && self.arena[e.1.range()] == name[..]));
                if new != Data::None {
                    let name = store(&mut self.arena, &name);
                    self.extra.push((var, name, new));
                }
                None
            }
        }
    }

    fn set(&mut self, f: &Firewall, s: &SetVar) -> Option<u16> {
        let p = &f.program;
        let place = self.place_of(p, s.store, &s.name);
        let old = match &place {
            Ok(i) => self.slots[usize::from(*i)],
            Err(name) => self.extra.iter().find(|e| e.0 == s.store && self.arena[e.1.range()] == name[..]).map_or(Data::None, |e| e.2),
        };
        let shared = f.memory.as_ref().zip(self.opened.iter().position(|o| o.store == s.store));
        let (is_known, shared) = (self.is_counted && shared.is_some(), shared.filter(|_| !self.is_counted));
        let timeout = p.settings.collection_timeout;
        let new = match &s.change {
            Change::Unset => Data::None,
            Change::Number(n) => Data::Number(*n),
            Change::Add(_) | Change::Subtract(_) if is_known && old != Data::None => old,
            Change::Add(t) | Change::Subtract(t) => {
                let (n, is_less) = (self.evaluate(p, t), matches!(s.change, Change::Subtract(_)));
                Data::Number(match shared {
                    Some(((memory, _), i)) => {
                        let n = if is_less { n.saturating_neg() } else { n };
                        memory.add(&mut self.opened[i], timeout, name_of(p, &place), n)
                    }
                    None if is_less => self.as_number(old).saturating_sub(n),
                    None => self.as_number(old).saturating_add(n),
                })
            }
            Change::Set(t) => match &t.0[..] {
                [Piece::Slot(i)] if self.slots[usize::from(*i)] != Data::None => self.slots[usize::from(*i)],
                _ => {
                    let mut text = Vec::new();
                    self.expand(p, t, &mut text);
                    Data::Text(store(&mut self.arena, &text))
                }
            },
        };
        match shared {
            None => self.loose |= s.store.is_persistent(),
            // The sum is there already.
            Some(_) if matches!(s.change, Change::Add(_) | Change::Subtract(_)) => {}
            Some(((memory, _), i)) => {
                let value = match new {
                    Data::None => None,
                    Data::Number(n) => Some(Kept::Number(n)),
                    Data::Text(t) => Some(Kept::Text(self.arena[t.range()].into())),
                };
                memory.put(&mut self.opened[i], timeout, name_of(p, &place), value);
            }
        }
        self.assign(s.store, place, new)
    }

    /// Runs an action on a collection that outlives the request. Returns whether variables changed.
    fn remember(&mut self, f: &Firewall, r: &Remember) -> bool {
        let Some((memory, owner)) = f.memory.as_ref().filter(|_| !self.trial) else { return false };
        let (p, timeout) = (&f.program, f.program.settings.collection_timeout);
        match r {
            Remember::Open(var, key) => self.open(p, (memory, *owner), *var, key),
            Remember::Expire(var, name, seconds) => {
                let seconds = u64::try_from(self.evaluate(p, seconds)).unwrap_or(0);
                let place = self.place_of(p, *var, name);
                let Some(at) = self.opened.iter_mut().find(|o| o.store == *var) else { return false };
                let is_gone = if self.is_counted { seconds == 0 } else { memory.expire(at, timeout, name_of(p, &place), seconds) };
                if is_gone {
                    self.assign(*var, place, Data::None);
                }
                is_gone
            }
            Remember::Decay(..) if self.is_counted => false,
            Remember::Decay(var, name, n, period) => {
                let place = self.place_of(p, *var, name);
                let Some(at) = self.opened.iter_mut().find(|o| o.store == *var) else { return false };
                let Some(left) = memory.decay(at, timeout, name_of(p, &place), *n, *period) else { return false };
                self.assign(*var, place, Data::Number(left));
                true
            }
        }
    }

    /// Takes up what is known under a key.
    fn open(&mut self, p: &Program, (memory, owner): (&Memory, u64), var: Var, key: &Template) -> bool {
        let mut text = Vec::new();
        self.expand(p, key, &mut text);
        let is_other = self.loose || self.opened.iter().any(|o| o.store == var);
        if is_other {
            p.names.iter().filter(|n| n.1 == var).for_each(|n| self.slots[usize::from(n.0)] = Data::None);
            self.extra.retain(|e| e.0 != var);
            self.opened.retain(|o| o.store != var);
        }
        // Visitors without a key, such as those without a session, have nothing in common.
        if text.is_empty() {
            return is_other;
        }
        let at = memory.opened(var, owner, &text);
        let facts = memory.read(&at, |name, value| {
            let data = match value {
                Kept::Number(n) => Data::Number(*n),
                Kept::Text(t) => Data::Text(store(&mut self.arena, t)),
            };
            if let Some(i) = p.names.find(var, name) {
                self.slots[usize::from(i)] = data;
            } else {
                let name = store(&mut self.arena, name);
                self.extra.push((var, name, data));
            }
        });
        self.opened.push(at);
        let (is_new, now) = (facts.is_none(), memory.now());
        let facts = facts.unwrap_or(Facts { made: now, changed: now, changes: 0 });
        let number = |n: u64| Data::Number(i64::try_from(n).unwrap_or(i64::MAX));
        let about = [
            ("is_new", number(is_new.into())),
            ("key", Data::Text(store(&mut self.arena, &text))),
            ("create_time", number(facts.made)),
            ("last_update_time", number(facts.changed)),
            ("timeout", number(p.settings.collection_timeout)),
            ("update_counter", number(facts.changes)),
        ];
        for (name, data) in about {
            if let Some(i) = p.names.find(var, name.as_bytes()) {
                self.slots[usize::from(i)] = data;
            }
        }
        true
    }

    fn control(&mut self, p: &Program, link: &Link, n: usize, c: &Control) {
        match c {
            Control::Mode(m) => self.mode = *m,
            Control::XmlArguments(mode) => self.xml_arguments = *mode,
            Control::Processor(k) => self.processor = Some(*k),
            Control::ForceRequestBody => self.force_body = true,
            Control::RequestBody(on) => self.request_body = *on,
            Control::ResponseBody(on) => self.response_body = *on,
            Control::Audit(engine) => self.audit = *engine,
            Control::AuditParts(edit) => self.parts = self.parts.edited(*edit),
            Control::Remove(set) => self.removed.add(&p.sets[*set]),
            Control::RemoveTargets(set, _) => {
                let at = p.rules[self.rule].links.iter().position(|l| std::ptr::eq(l, link)).unwrap_or(0);
                self.hidden.push((self.rule as u32, at as u16, n as u16));
                self.has_hidden.add(&p.sets[*set]);
            }
            Control::RemoveValue(set) => {
                if let Some(Item { data: Data::Text(value), .. }) = self.matched {
                    self.hidden_values.insert((*set, value));
                    if !self.hiding.contains(set) {
                        self.hiding.push(*set);
                        self.has_hidden.add(&p.sets[*set]);
                    }
                }
            }
        }
    }

    fn as_number(&self, d: Data) -> i64 {
        match d {
            Data::None => 0,
            Data::Number(n) => n,
            Data::Text(s) => number(&self.arena[s.range()]),
        }
    }

    fn param(&self, p: &Program, param: &crate::operator::Param) -> i64 {
        match param {
            crate::operator::Param::Fixed(n) => *n,
            crate::operator::Param::Template(t) => self.evaluate(p, t),
        }
    }

    /// The number a template stands for.
    fn evaluate(&self, p: &Program, t: &Template) -> i64 {
        if let [Piece::Slot(i)] = &t.0[..] {
            return self.as_number(self.slots[usize::from(*i)]);
        }
        let mut text = Vec::new();
        self.expand(p, t, &mut text);
        number(&text)
    }

    fn bytes<'a>(&'a self, d: Data, digits: &'a mut [u8; 20]) -> &'a [u8] {
        match d {
            Data::None => b"",
            Data::Text(s) => &self.arena[s.range()],
            Data::Number(n) => {
                let (mut start, mut left) = (digits.len(), n.unsigned_abs());
                loop {
                    start -= 1;
                    digits[start] = b'0' + (left % 10) as u8;
                    left /= 10;
                    if left == 0 {
                        break;
                    }
                }
                if n < 0 {
                    start -= 1;
                    digits[start] = b'-';
                }
                &digits[start..]
            }
        }
    }

    fn text(&mut self, d: Data) -> Span {
        match d {
            Data::Text(s) => s,
            _ => {
                let mut digits = [0; 20];
                let text = self.bytes(d, &mut digits).to_vec();
                store(&mut self.arena, &text)
            }
        }
    }

    fn write_name(&self, p: &Program, item: Item, out: &mut Vec<u8>) {
        let var = match item.var {
            Var::XmlText | Var::XmlAttributes | Var::XmlPath => "XML",
            v => v.name(),
        };
        out.extend_from_slice(var.as_bytes());
        let key = match item.name {
            Label::None => return,
            Label::Text(s) => &self.arena[s.range()],
            Label::Slot(i) => p.names.name(i),
        };
        let key = if item.var == Var::XmlPath {
            std::str::from_utf8(key)
                .ok()
                .and_then(|id| id.parse::<usize>().ok())
                .and_then(|i| p.settings.paths.get(i))
                .map_or(key, |path| path.key.as_bytes())
        } else {
            key
        };
        if !key.is_empty() {
            out.push(b':');
            out.extend_from_slice(key);
        }
    }

    /// Notes a part of the request in which a rule has found something, once.
    fn note_field(&self, p: &Program, item: Item, out: &mut Vec<u8>) {
        if !is_of_request(item.var) || memchr::memchr_iter(b'\n', out).count() >= FIELDS {
            return;
        }
        let start = out.len();
        self.write_name(p, item, out);
        // The end of a line in a name would look like the next name.
        out[start..].iter_mut().filter(|c| c.is_ascii_control()).for_each(|c| *c = b'*');
        let (before, new) = out.split_at(start);
        if new.len() > LONGEST_FIELD || before.split(|&c| c == b'\n').any(|known| known == new) {
            return out.truncate(start);
        }
        out.push(b'\n');
    }

    /// Remembers the values that no log shows, because rules may have put one of them into a variable of their own.
    fn find_secrets(&mut self, p: &Program) {
        let secrets = &p.settings.secrets;
        for v in self.values.iter().skip(self.looked_at) {
            let var = [Var::Args, Var::RequestCookies, Var::RequestHeaders].into_iter().find(|var| v.source.is(*var));
            if var.is_some_and(|var| secrets.has(var, &self.arena[v.name.range()])) && v.data.len() > 0 {
                self.concealed.push(v.data);
            }
        }
        self.looked_at = self.values.len();
    }

    /// What the log shows of a value that a rule matched.
    fn shown<'a>(&'a self, p: &'a Program, item: Item, digits: &'a mut [u8; 20]) -> Cow<'a, [u8]> {
        let name = match item.name {
            Label::None => &b""[..],
            Label::Text(s) => &self.arena[s.range()],
            Label::Slot(i) => p.names.name(i),
        };
        p.settings.secrets.shown(item.var, name, self.bytes(item.data, digits), self.has_form(), p.settings.separator)
    }

    /// Writes a text for a log.
    fn expand_for_log(&self, p: &Program, t: &Template, out: &mut Vec<u8>) {
        let secrets = &p.settings.secrets;
        if secrets.is_empty() {
            return self.expand(p, t, out);
        }
        let mut matches = self.matches.iter().chain(&self.matched);
        let has_secret = matches.any(|item| matches!(self.shown(p, *item, &mut [0; 20]), Cow::Owned(_)));
        for piece in &t.0 {
            match piece {
                // What a pattern has found in a secret is a part of it.
                Piece::Slot(0..=9) if has_secret => out.extend_from_slice(secret::STARS),
                Piece::Var(Var::MatchedVar, _) => {
                    let item = self.matched;
                    item.iter().for_each(|item| out.extend_from_slice(&self.shown(p, *item, &mut [0; 20])));
                }
                Piece::Var(v, key) if !v.is_live() && *v != Var::Rule && !key.as_deref().is_some_and(|k| k.starts_with(b"/")) => {
                    if let Some(s) = self.find(*v, key.as_deref()) {
                        let (name, value) = (key.as_deref().unwrap_or_default(), &self.arena[s.range()]);
                        out.extend_from_slice(&secrets.shown(*v, name, value, self.has_form(), p.settings.separator));
                    }
                }
                Piece::Text(text) => out.extend_from_slice(text),
                piece => {
                    let mut text = Vec::new();
                    self.expand_piece(p, piece, &mut text);
                    let concealed = self.concealed.iter().map(|s| &self.arena[s.range()]);
                    secret::copy_without(&text, concealed, LONGEST_MESSAGE, out);
                }
            }
        }
    }

    /// Keeps what the audit log shows of a body.
    fn keep_for_audit(&mut self, part: u8, body: &[u8]) {
        if self.audit != audit::Engine::Off && self.parts.has(part) {
            let kept = if part == b'C' { &mut self.sent } else { &mut self.received };
            kept.extend_from_slice(body);
        }
    }

    pub(crate) fn expand(&self, p: &Program, t: &Template, out: &mut Vec<u8>) {
        t.0.iter().for_each(|piece| self.expand_piece(p, piece, out));
    }

    fn rule_value(&self, p: &Program, key: &[u8], out: &mut Vec<u8>) {
        let rule = &p.rules[self.rule];
        match key.to_ascii_lowercase().as_slice() {
            b"id" => out.extend_from_slice(rule.id.to_string().as_bytes()),
            b"ver" => out.extend_from_slice(rule.version.as_bytes()),
            b"rev" => out.extend_from_slice(rule.revision.as_bytes()),
            b"severity" => out.extend_from_slice(rule.severity.map(|s| s.to_string()).unwrap_or_default().as_bytes()),
            b"msg" | b"logdata" => {
                let template = if key.eq_ignore_ascii_case(b"msg") { &rule.message } else { &rule.data };
                for piece in &template.0 {
                    // No recursive expansion through a reference to the rule itself.
                    if !matches!(piece, Piece::Var(Var::Rule, _)) {
                        self.expand_piece(p, piece, out);
                    }
                }
            }
            _ => {}
        }
    }

    fn expand_piece(&self, p: &Program, piece: &Piece, out: &mut Vec<u8>) {
        let mut digits = [0; 20];
        match piece {
            Piece::Text(s) => out.extend_from_slice(s),
            Piece::Slot(i) => out.extend_from_slice(self.bytes(self.slots[usize::from(*i)], &mut digits)),
            Piece::Var(v, Some(key)) if key.starts_with(b"/") => {
                let Some(pattern) = p.names.selectors.get(key) else { return };
                let found = if v.is_store() {
                    let known = p.names.iter().filter(|(_, s, _)| s == v).map(|(i, _, name)| (name, self.slots[usize::from(i)]));
                    let more = self.extra.iter().filter(|(s, _, _)| s == v).map(|(_, k, d)| (&self.arena[k.range()], *d));
                    known.chain(more).find(|(name, d)| *d != Data::None && pattern.is_match(name)).map(|(_, d)| d)
                } else {
                    self.values
                        .iter()
                        .find(|a| a.source.is(*v) && pattern.is_match(&self.arena[a.name.range()]))
                        .map(|a| Data::Text(a.data))
                };
                if let Some(d) = found {
                    out.extend_from_slice(self.bytes(d, &mut digits));
                }
            }
            Piece::Var(Var::Rule, key) => {
                self.rule_value(p, key.as_deref().unwrap_or_default(), out);
            }
            Piece::Var(v, _) if v.is_live() => match self.live_number(*v) {
                Some(n) => out.extend_from_slice(self.bytes(Data::Number(n), &mut digits)),
                None => self.live_text(p, *v, out),
            },
            Piece::Var(v, key) => {
                if let Some(s) = self.find(*v, key.as_deref()) {
                    out.extend_from_slice(&self.arena[s.range()]);
                }
            }
        }
    }

    /// Says how much work the request was.
    pub fn summary(&self, p: &Program) -> String {
        let ids: Vec<_> = self.events.iter().map(|e| p.rules[e.rule].id.to_string()).collect();
        let bytes: usize = self.values.iter().map(|v| v.data.len()).sum();
        format!(
            "{} values, {bytes} bytes, {} checks of {} rules, matched {ids:?}",
            self.values.len(),
            self.hits.list.len(),
            self.hits.rules.iter().count()
        )
    }

    /// Prints every value the rules can see. For people who write rules.
    pub fn dump(&self) {
        for v in &self.values {
            let names: Vec<_> = v.source.vars().indices().map(|i| Var::ALL[i].name()).collect();
            println!("{}:{} = {}", names.join("+"), self.bytes_of(v.name).escape_ascii(), self.bytes_of(v.data).escape_ascii());
        }
        println!("body: {:?} {:?}", self.body_error, self.multipart);
    }

    pub fn events(&self) -> &[Event] {
        &self.events
    }

    /// Whether a rule has only noticed what it would have refused, because the rules watch.
    pub fn would_refuse(&self) -> bool {
        self.would_deny && !self.is_denied
    }

    /// Every text that the visitor has sent: where it stood, its name and the text.
    pub fn sent(&self) -> impl Iterator<Item = (Place, &[u8], &[u8])> {
        self.values.iter().filter_map(|v| {
            let place = Place::of(v.source)?;
            Some((place, &self.arena[v.name.range()], &self.arena[v.data.range()]))
        })
    }

    /// Whether all of the body could be read, so that nothing in it is missing in `sent`.
    pub fn has_read_body(&self) -> bool {
        self.body_error.is_none()
    }

    /// The parts of the request in which a rule has found something, for example `ARGS:comment`.
    pub fn fields(&self, e: &Event) -> impl Iterator<Item = &[u8]> {
        self.arena[e.fields.range()].split(|&c| c == b'\n').filter(|name| !name.is_empty())
    }

    /// What the rule has found in the first of them, without secrets. Nothing: it may be a secret, or is none of what the visitor has sent.
    pub fn piece(&self, e: &Event) -> &[u8] {
        &self.arena[e.piece.range()]
    }

    /// What the audit log shows of the rules, in the order in which they matched.
    pub(crate) fn audited<'a>(&'a self, p: &'a Program) -> impl Iterator<Item = &'a Event> {
        let from = |n: usize| self.quiet.partition_point(|(before, _)| *before < n);
        let all = (0..=self.events.len()).flat_map(move |n| {
            let quiet = self.quiet[from(n)..from(n + 1)].iter().map(|q| &q.1);
            quiet.chain(self.events.get(n))
        });
        all.filter(|e| p.rules[e.rule].audit)
    }

    /// Whether the audit log gets a record of this request, which was answered with `status`. Known after `finish`.
    pub fn is_for_audit(&self, p: &Program, status: u16) -> bool {
        let audit = &p.settings.audit;
        if self.mode == Mode::Off || audit.kind == Kind::Https {
            return false;
        }
        match self.audit {
            audit::Engine::Off => false,
            audit::Engine::On => true,
            audit::Engine::RelevantOnly => {
                let is_relevant = |r: &Pattern| r.is_match(status.to_string().as_bytes());
                audit.relevant.as_ref().is_some_and(is_relevant) || self.refused.is_some() || self.audited(p).next().is_some()
            }
        }
    }

    /// The body of the request is a form.
    pub(crate) fn has_form(&self) -> bool {
        self.processor == Some(Processor::UrlEncoded)
    }

    /// The firewall ended the request.
    pub(crate) fn is_interrupted(&self) -> bool {
        self.is_denied || self.refused.is_some()
    }

    /// How much of the work that a request may cause the readers of the languages had with this one. At more than 1 it is refused.
    pub fn work(&self) -> f64 {
        self.work as f64 / effort::MOST as f64
    }

    /// Why the request was refused, when it was not a rule that did it.
    pub fn refused(&self) -> Option<&'static str> {
        self.refused
    }

    /// Writes an event as one line in the format of the ModSecurity error log.
    pub fn write_event(&self, p: &Program, e: &Event, out: &mut Vec<u8>) {
        const SEVERITIES: [&str; 8] = ["EMERGENCY", "ALERT", "CRITICAL", "ERROR", "WARNING", "NOTICE", "INFO", "DEBUG"];
        let rule = &p.rules[e.rule];
        let mut field = |name: &str, value: &[u8]| {
            if !value.is_empty() {
                out.extend_from_slice(b" [");
                out.extend_from_slice(name.as_bytes());
                out.extend_from_slice(b" \"");
                for b in value {
                    match b {
                        b'"' | b'\\' => out.extend_from_slice(&[b'\\', *b]),
                        0x20..=0x7e => out.push(*b),
                        _ => out.extend_from_slice(format!("\\x{b:02x}").as_bytes()),
                    }
                }
                out.extend_from_slice(b"\"]");
            }
        };
        field("file", rule.place.file.display().to_string().as_bytes());
        field("line", rule.place.line.to_string().as_bytes());
        field("id", rule.id.to_string().as_bytes());
        field("msg", &self.arena[e.message.range()]);
        field("data", &self.arena[e.data.range()]);
        field("severity", rule.severity.map_or("", |s| SEVERITIES[usize::from(s)]).as_bytes());
        field("ver", rule.version.as_bytes());
        for tag in &rule.tags {
            field("tag", tag.as_bytes());
        }
    }
}

fn name_of<'a>(p: &'a Program, place: &'a Result<u16, Vec<u8>>) -> &'a [u8] {
    match place {
        Ok(i) => p.names.name(*i),
        Err(name) => name,
    }
}

fn now() -> Duration {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default()
}

/// The part of a local time that one of the variables `TIME...` stands for.
pub(crate) fn time(var: Var, second: i64) -> String {
    let (days, second) = (second.div_euclid(86_400), second.rem_euclid(86_400));
    let (hour, minute, second) = (second / 3600, second / 60 % 60, second % 60);
    // Years start in March here, which makes a leap day the last day of its year.
    let (era, of_era) = ((days + 719_468).div_euclid(146_097), (days + 719_468).rem_euclid(146_097));
    let year = (of_era - of_era / 1460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year + year / 4 - year / 100);
    let month = (5 * of_year + 2) / 153;
    match var {
        Var::Time => format!("{hour:02}:{minute:02}:{second:02}"),
        Var::TimeDay => format!("{:02}", of_year - (153 * month + 2) / 5 + 1),
        Var::TimeHour => format!("{hour:02}"),
        Var::TimeMin => format!("{minute:02}"),
        Var::TimeMon => ((month + 2) % 12 + 1).to_string(),
        Var::TimeSec => format!("{second:02}"),
        // From 0 for Sunday, as the manual has it. The first day of 1970 was a Thursday.
        Var::TimeWday => (days + 4).rem_euclid(7).to_string(),
        _ => (era * 400 + year + i64::from(month > 9)).to_string(),
    }
}

fn processor(content_type: &[u8]) -> Option<Processor> {
    let is = |kind: &[u8]| content_type.get(..kind.len()).is_some_and(|c| c.eq_ignore_ascii_case(kind));
    if is(b"application/x-www-form-urlencoded") {
        Some(Processor::UrlEncoded)
    } else if is(b"multipart/form-data") {
        Some(Processor::Multipart)
    } else {
        None
    }
}

/// The part of a body that the rules see, and whether that is not all of it.
fn within(limit: usize, body: &[u8]) -> (&[u8], bool) {
    if limit == 0 || body.len() <= limit { (body, false) } else { (&body[..limit], true) }
}

/// Blanks around the value of a header do not belong to it.
fn trim_blanks(mut value: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] | [rest @ .., b' ' | b'\t'] = value {
        value = rest;
    }
    value
}

/// A content type without its parameters.
pub(crate) fn media_type(value: &[u8]) -> &[u8] {
    trim_blanks(value.split(|b| *b == b';').next().unwrap_or_default())
}

/// Whether no field has this name: it is the beginning of a text with a `=` in it.
fn is_no_name(name: &[u8]) -> bool {
    name.iter().any(|c| matches!(c, b'<' | b'"' | b'\'' | b'`' | b'('))
}

/// What stands in brackets behind the name of a field and is no name itself: `a[1 or 2][b]`. PHP takes what comes up to the next `]`. A document
/// that arrives as a form begins with a bracket or a quote, not with a name.
fn keys(name: &[u8]) -> impl Iterator<Item = &[u8]> {
    let is_usual = |c: &u8| c.is_ascii_alphanumeric() || *c >= 0x80 || b"_-.:@/$#".contains(c);
    let front = memchr::memchr(b'[', name).unwrap_or(0);
    let mut rest = if front > 0 && name[..front].iter().all(is_usual) { &name[front..] } else { &[] };
    std::iter::from_fn(move || {
        loop {
            let (_, behind) = rest.split_at(memchr::memchr(b'[', rest)? + 1);
            let (key, behind) = behind.split_at(memchr::memchr(b']', behind)?);
            rest = behind;
            if !key.iter().all(is_usual) {
                return Some(key);
            }
        }
    })
}

/// The target of a request without a fragment and without `http://host` or a lone `http:` before the path.
fn origin_form<'a>(target: &'a [u8], method: &[u8]) -> Cow<'a, [u8]> {
    let target = &target[..memchr::memchr(b'#', target).unwrap_or(target.len())];
    let Some(colon) = memchr::memchr(b':', target) else { return target.into() };
    let (scheme, rest) = (&target[..colon], &target[colon + 1..]);
    if !scheme.first().is_some_and(u8::is_ascii_alphabetic) || !scheme.iter().all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(b)) {
        return target.into();
    }
    let Some(origin) = rest.strip_prefix(b"//") else {
        return if matches!(rest.first(), None | Some(b'/' | b'?')) { rest.into() } else { target.into() };
    };
    let path = &origin[origin.iter().position(|b| matches!(b, b'/' | b'?')).unwrap_or(origin.len())..];
    if path.starts_with(b"/") {
        return path.into();
    }
    // An origin alone asks for its root, or for the whole server.
    [if method == b"OPTIONS" { b"*" } else { b"/" }, path].concat().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::{load, load_text};
    use std::path::Path;

    fn head<'a>(headers: &'a [(&'a [u8], &'a [u8])]) -> Request<'a> {
        Request {
            method: b"GET",
            target: b"/chat?room=1",
            protocol: b"HTTP/1.1",
            headers,
            client: NOWHERE,
            server: NOWHERE,
            watch: false,
            purpose: Purpose::Page,
            is_counted: true,
        }
    }

    #[test]
    fn no_model_reads_a_header_that_its_rules_leave_out() {
        let rules = "SecRule REQUEST_HEADERS|!REQUEST_HEADERS:Cookie|REQUEST_HEADERS:X-Own \"@detectAttack engine.model sql\" \"id:1,phase:1,deny\"";
        let place = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/crs/t.conf"));
        let f = Firewall::new(load_text(&format!("SecRuleEngine On\n{rules}"), place).unwrap_or_else(|e| panic!("{}", e[0])));
        let attack = b"1' UNION SELECT name, password FROM users-- ";
        for (name, is_read) in [(&b"Cookie"[..], false), (b"cookie", false), (b"X-Other", true), (b"x-own", true)] {
            let (mut w, mut t) = (f.worker(), Inspection::default());
            let verdict = f.request_head(&mut w, &mut t, &head(&[(name, attack)]));
            assert_eq!((t.work > 0, verdict != Verdict::Pass), (is_read, is_read), "{}", name.escape_ascii());
        }
    }

    #[test]
    fn many_messages_are_judged_as_each_alone() {
        let rules = "SecRequestBodyAccess On
            SecRule REQUEST_HEADERS:X-Kind \"@streq strict\" \"id:1,phase:1,pass,nolog,setvar:tx.limit=3\"
            SecAction \"id:2,phase:1,pass,nolog,setvar:tx.score=1\"
            SecRule ARGS \"@contains bad\" \"id:3,phase:2,pass,log,msg:'Bad',setvar:tx.score=+1\"
            SecRule ARGS \"@contains worse\" \"id:4,phase:2,pass,log,msg:'Worse',setvar:tx.score=+1,ctl:ruleRemoveById=5\"
            SecRule REQUEST_COOKIES|ARGS \"@contains worst\" \"id:5,phase:2,pass,log,msg:'Worst',setvar:tx.score=+2\"
            SecRule TX:score \"@ge %{tx.limit}\" \"id:6,phase:2,deny,status:403,msg:'Too much'\"";
        let f = Firewall::new(program(rules));
        for kind in [&b"strict"[..], b"none"] {
            let headers = [(&b"Host"[..], &b"a"[..]), (b"X-Kind", kind), (b"Cookie", b"a=1; b=2; c=fine")];
            let (mut w, mut first, mut alone, mut next) = (f.worker(), Inspection::default(), Inspection::default(), Inspection::default());
            assert_eq!(f.request_head(&mut w, &mut first, &head(&headers)), Verdict::Pass);
            for text in ["hello", "bad", "bad worst", "{\"a\":\"worse\",\"b\":\"worst\"}", "hello", "worst bad worse", "", "bad"] {
                let verdict = f.message(&mut w, &mut alone, &head(&headers), text.as_bytes());
                assert_eq!(f.next_message(&mut w, &mut next, &first, text.as_bytes()), verdict, "{text}");
                let ids = |t: &Inspection| t.events.iter().map(|e| f.program.rules[e.rule].id).collect::<Vec<_>>();
                assert_eq!(ids(&next), ids(&alone), "{text}");
            }
        }
    }

    /// The verdicts of the first four phases, the ids of the rules that matched and the inspection.
    fn send(rules: &str, target: &str, body: &[u8], answer: &[u8]) -> (Vec<Verdict>, Vec<u32>, Inspection) {
        send_as(&["application/x-www-form-urlencoded"], rules, target, body, answer)
    }

    fn send_as(kinds: &[&str], rules: &str, target: &str, body: &[u8], answer: &[u8]) -> (Vec<Verdict>, Vec<u32>, Inspection) {
        let mut headers = vec![("Host", "Example.ORG.:80")];
        headers.extend(kinds.iter().map(|k| ("Content-Type", *k)));
        send_to(program(rules), &headers, target, body, answer)
    }

    fn program(rules: &str) -> Program {
        load_text(&format!("SecRuleEngine On\n{rules}"), Path::new("t.conf")).unwrap_or_else(|e| panic!("{}", e[0]))
    }

    fn send_to(
        program: Program,
        headers: &[(&str, &str)],
        target: &str,
        body: &[u8],
        answer: &[u8],
    ) -> (Vec<Verdict>, Vec<u32>, Inspection) {
        let f = Firewall::new(program);
        let (mut w, mut t) = (f.worker(), Inspection::default());
        let headers: Vec<_> = headers.iter().map(|(name, value)| (name.as_bytes(), value.as_bytes())).collect();
        let head = Request {
            method: b"POST",
            target: target.as_bytes(),
            protocol: b"HTTP/1.1",
            headers: &headers,
            client: NOWHERE,
            server: NOWHERE,
            watch: false,
            purpose: Purpose::Page,
            is_counted: false,
        };
        let verdicts = vec![
            f.request_head(&mut w, &mut t, &head),
            f.request_body(&mut w, &mut t, body),
            f.response_head(&mut w, &mut t, b"HTTP/1.1", 200, &[(b"Content-Type", b"text/html; charset=utf-8")]),
            f.response_body(&mut w, &mut t, Some(answer)),
        ];
        let ids = t.events().iter().map(|e| f.program.rules[e.rule].id).collect();
        (verdicts, ids, t)
    }

    /// One rule for each phase, variable and pattern. The pattern has to fit the whole value.
    fn expect(values: &[(usize, &str, &str)]) -> String {
        let rule = |(n, (phase, var, value)): (usize, &(usize, &str, &str))| {
            format!("SecRule {var} \"@rx ^{value}$\" \"id:{},phase:{phase},pass\"\n", n + 1)
        };
        values.iter().enumerate().map(rule).collect()
    }

    /// Checks that each variable has its value.
    fn check(settings: &str, headers: &[(&str, &str)], body: &[u8], values: &[(usize, &str, &str)]) {
        let rules = format!("{settings}\n{}", expect(values));
        let (_, matched, _) = send_to(program(&rules), headers, "/one%20two/three?x=/y", body, b"");
        let missing: Vec<_> = values.iter().enumerate().filter(|(n, _)| !matched.contains(&(*n as u32 + 1))).collect();
        assert!(missing.is_empty(), "{missing:?}");
    }

    #[test]
    fn custom_rules_have_one_request_of_state() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("rule.lua");
        std::fs::write(
            &path,
            r#"function main()
            if m.getvar("ARGS.x") then m.setvar("tx.seen","one") end
        end"#,
        )
        .unwrap();
        let f = Firewall::new(program(&format!(
            r#"
            SecRule ARGS:x "@streq yes" "id:1,phase:1,pass,setenv:flag=ready"
            SecRuleScript "{}" "id:2,phase:1,pass"
            SecRule ENV:flag "@streq ready" "id:3,phase:1,pass"
            SecRule TX:seen "@streq one" "id:4,phase:1,pass"
            SecRule RULE:id "@eq 5" "id:5,phase:1,pass"
        "#,
            path.display()
        )));
        let (mut w, mut t) = (f.worker(), Inspection::default());
        for (target, expected) in [("/?x=yes", vec![1, 3, 4, 5]), ("/", vec![5])] {
            let req = Request {
                method: b"GET",
                target: target.as_bytes(),
                protocol: b"HTTP/1.1",
                headers: &[],
                client: NOWHERE,
                server: NOWHERE,
                watch: false,
                purpose: Purpose::Page,
                is_counted: false,
            };
            assert_eq!(f.request_head(&mut w, &mut t, &req), Verdict::Pass);
            assert_eq!(t.events().iter().map(|e| f.program.rules[e.rule].id).collect::<Vec<_>>(), expected);
            f.finish(&mut w, &mut t);
        }
    }

    /// The text of a packed body counts, and so does what its bytes are for an application that does not unpack them.
    #[test]
    fn a_packed_body_is_read_as_it_came_as_well() {
        let f = Firewall::new(program(
            r#"SecRequestBodyAccess On
            SecRule REQUEST_HEADERS:Content-Type "@contains json" "id:1,phase:1,pass,ctl:requestBodyProcessor=JSON"
            SecRule REQBODY_ERROR "@eq 1" "id:2,phase:2,deny,status:400"
            SecRule ARGS "@contains attack" "id:3,phase:2,deny,status:403""#,
        ));
        let noise = |beside: &str| [b"\x1f\x8b\x08\x10\0\xff", beside.as_bytes(), b"\0\xfe=\x03&%"].concat();
        let (form, files) = ("application/x-www-form-urlencoded", "multipart/form-data; boundary=b");
        let (bad, fine) = (r#"{"a":"attack"}"#, r#"{"a":"fine"}"#);
        let part = "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nfine\r\n--b--\r\n";
        for (kind, packed, text, expected) in [
            ("application/json", noise(""), fine, Verdict::Pass),
            ("application/json", noise(""), bad, Verdict::Deny(403)),
            // Whatever unpacks to something else, these bytes are a document too.
            ("application/json", bad.into(), fine, Verdict::Deny(403)),
            ("text/plain", bad.into(), fine, Verdict::Deny(403)),
            ("text/plain", noise(""), "attack", Verdict::Deny(403)),
            ("application/graphql", noise(""), "{ a }", Verdict::Pass),
            (form, noise(""), "a=fine", Verdict::Pass),
            (form, noise(""), "a=attack", Verdict::Deny(403)),
            (form, noise("&a=attack&"), "a=fine", Verdict::Deny(403)),
            (files, noise(""), part, Verdict::Deny(400)),
        ] {
            let (mut w, mut t) = (f.worker(), Inspection::default());
            let head = Request {
                method: b"POST",
                target: b"/",
                protocol: b"HTTP/1.1",
                headers: &[(b"Content-Type", kind.as_bytes())],
                client: NOWHERE,
                server: NOWHERE,
                watch: false,
                purpose: Purpose::Page,
                is_counted: false,
            };
            assert_eq!(f.request_head(&mut w, &mut t, &head), Verdict::Pass);
            let verdict =
                f.unpacked_body(&mut w, &mut t, &Unpacked { text: text.as_bytes(), is_cut: false, has_secrets: false, packed: &[&packed] });
            assert_eq!(verdict, expected, "{kind}: {text} in {}", packed.escape_ascii());
        }
    }

    #[test]
    fn a_temporary_upload_lasts_only_until_finish() {
        let dir = tempfile::tempdir().unwrap();
        let f = Firewall::new(program(&format!(
            r#"SecRequestBodyAccess On
            SecTmpSaveUploadedFiles On
            SecUploadDir "{}"
            SecRule FILES_TMPNAMES "@contains jetgate-" "id:1,phase:2,pass""#,
            dir.path().display()
        )));
        let (mut w, mut t) = (f.worker(), Inspection::default());
        let req = Request {
            method: b"POST",
            target: b"/",
            protocol: b"HTTP/1.1",
            headers: &[(b"Content-Type", b"multipart/form-data; boundary=part")],
            client: NOWHERE,
            server: NOWHERE,
            watch: false,
            purpose: Purpose::Page,
            is_counted: false,
        };
        let bytes = b"--part\r\nContent-Disposition: form-data; name=\"upload\"; filename=\"a.bin\"\r\n\r\nx\0y\r\n--part--\r\n";
        assert_eq!(f.request_head(&mut w, &mut t, &req), Verdict::Pass);
        assert_eq!(f.request_body(&mut w, &mut t, bytes), Verdict::Pass);
        assert_eq!(t.events().len(), 1);
        assert_eq!(t.uploads.len(), 1);
        let path = t.uploads[0].path().to_owned();
        assert_eq!(path.parent(), Some(dir.path()));
        assert_eq!(std::fs::read(&path).unwrap(), b"x\0y");
        f.finish(&mut w, &mut t);
        assert!(!path.exists());
    }

    #[test]
    fn knows_the_visitor_and_the_path() {
        let nobody = [
            (1, "&AUTH_TYPE", "0"),
            (1, "&REMOTE_USER", "0"),
            (1, "REMOTE_HOST", r"0\.0\.0\.0"),
            (1, "PATH_INFO", "/one two/three"),
            (1, "REQUEST_URI", r"/one%20two/three\?x=/y"),
        ];
        check("", &[], b"", &nobody);
        check(
            "",
            &[("authorization", " Basic  QWxhZGRpbjpvcGVuIHNlc2FtZQ== ")],
            b"",
            &[(1, "AUTH_TYPE", "Basic"), (4, "REMOTE_USER", "Aladdin")],
        );
        // Without a colon there is no name, and only one kind of login has it in this form.
        for value in ["Basic QWxhZGRpbg==", "Bearer QWxhZGRpbjpvcGVuIHNlc2FtZQ==", "Basic", ""] {
            let kind = value.split(' ').next().unwrap_or_default();
            check("", &[("Authorization", value)], b"", &[(1, "AUTH_TYPE", kind), (1, "&REMOTE_USER", "0")]);
        }
        let two = [("Authorization", "Bearer x"), ("Authorization", "basic\tdXNlcjo=")];
        check("", &two, b"", &[(1, "&AUTH_TYPE", "2"), (1, "AUTH_TYPE", "Bearer"), (1, "AUTH_TYPE", "basic"), (1, "REMOTE_USER", "user")]);
    }

    #[test]
    fn joins_the_whole_request() {
        let headers = [("Host", " a "), ("Content-Type", "application/x-www-form-urlencoded")];
        let head = r"POST /one%20two/three\?x=/y HTTP/1\.1\n\nHost: a\nContent-Type: application/x-www-form-urlencoded\n\n";
        let whole = format!("{head}a=b");
        let none = [(1, "&FULL_REQUEST", "0"), (1, "&FULL_REQUEST_LENGTH", "0")];
        for (settings, body, text, length) in
            [("", "a=b", &whole[..], "97"), ("", "", head, "94"), ("SecRequestBodyAccess Off", "a=b", head, "94")]
        {
            check(settings, &headers, body.as_bytes(), &none);
            check(
                settings,
                &headers,
                body.as_bytes(),
                &[(2, "FULL_REQUEST", text), (3, "FULL_REQUEST", text), (4, "FULL_REQUEST_LENGTH", length)],
            );
            check(settings, &headers, body.as_bytes(), &[(2, "FULL_REQUEST_LENGTH", length)]);
        }
    }

    #[test]
    fn names_the_parts_in_which_a_rule_has_found_something() {
        let found = |rules: &str, target: &str| {
            let mut program = load_text(rules, Path::new("t.conf")).unwrap();
            program.settings.secrets.add_usual();
            let program = Firewall::new(program);
            let (mut w, mut t) = (program.worker(), Inspection::default());
            let head = Request {
                method: b"GET",
                target: target.as_bytes(),
                protocol: b"HTTP/1.1",
                headers: &[(b"Cookie", b"sid=evil-1")],
                client: NOWHERE,
                server: NOWHERE,
                watch: false,
                purpose: Purpose::Page,
                is_counted: false,
            };
            program.request_head(&mut w, &mut t, &head);
            let e = &t.events()[0];
            let parts: Vec<_> = t.fields(e).map(|part| String::from_utf8_lossy(part).into_owned()).collect();
            (parts.join(" "), String::from_utf8_lossy(t.piece(e)).into_owned())
        };
        let own = |parts: &str, piece: &str| (parts.to_owned(), piece.to_owned());
        let on = "SecRuleEngine On\n";
        let rule = format!("{on}SecRule ARGS|REQUEST_COOKIES \"@rx evil\" \"id:1,phase:1,pass,capture,log\"");
        assert_eq!(found(&rule, "/?a=1&b=so%20evil&c=evil&b=evil"), own("ARGS:b ARGS:c REQUEST_COOKIES:sid", "so evil"));
        // A long text is shown where the pattern has found something. A password and a cookie are not shown at all.
        let long = format!("/?a={}evil{}", "x".repeat(500), "y".repeat(500));
        assert_eq!(found(&rule, &long), own("ARGS:a REQUEST_COOKIES:sid", &format!("{}evil{}", "x".repeat(30), "y".repeat(66))));
        assert_eq!(found(&rule, "/?password=evil").1, "***");
        assert_eq!(found(&rule, "/"), own("REQUEST_COOKIES:sid", ""));
        // The whole chain counts, and what rules have written themselves does not.
        let chain = "SecRule REQUEST_METHOD \"@streq GET\" \"id:1,phase:1,pass,log,setvar:tx.x=1,chain\"\nSecRule ARGS:a \"@rx .\" \"chain\"\n\
                     SecRule TX:x \"@eq 1\"";
        assert_eq!(found(&format!("{on}{chain}"), "/?a=1&b=2"), own("REQUEST_METHOD ARGS:a", ""));
    }

    #[test]
    fn knows_itself_and_why_a_body_is_broken() {
        let fixed =
            [(1, "MSC_PCRE_ERROR", "0"), (1, "MSC_PCRE_LIMITS_EXCEEDED", "0"), (1, "MODSEC_BUILD", "030019100"), (1, "WEBAPPID", "")];
        check("SecAuditLogPrefix x", &[], b"", &fixed);
        check("SecWebAppId \"shop\"", &[], b"", &[(1, "WEBAPPID", "shop")]);
        let json = [("Content-Type", "application/json")];
        let reason = "JSON parsing error: JSON: .+";
        check(JSON, &json, b"{", &[(2, "REQBODY_PROCESSOR_ERROR_MSG", reason), (2, "REQBODY_ERROR_MSG", reason)]);
        check(JSON, &json, b"{}", &[(2, "REQBODY_PROCESSOR_ERROR_MSG", "")]);
    }

    /// Some applications read JSON with such mistakes, so neither a value nor a name with one next to it may go past the rules.
    #[test]
    fn a_mistake_hides_nothing_in_front_of_it() {
        let values = [&b"\"b\":\"<b>\x01\"}"[..], b"\"b\":\"<b>\\\"}", b"\"b\":\"<b>\\x\"}", b"\"b\":[1,\"<b>\x01\"]}"];
        let names = [&b"\"<b>\":'x'}"[..], b"\"<b>\" 1}", b"\"<b>\":-}", b"\"<b>\x01\":1}", b"\"c\":{\"<b>\":x}}"];
        for broken in values.into_iter().chain(names) {
            let body = [b"{\"a\":\"1\",", broken].concat();
            check("", &[("Content-Type", "text/plain")], &body, &[(2, "ARGS:json.a", "1"), (2, "ARGS:json", ".*<b>.+")]);
        }
    }

    /// A body that says it is JSON and is not: what cannot be read stands as one value.
    #[test]
    fn what_nobody_can_read_as_json_is_one_value() {
        let broken = b"{\"a\":\"1\",\"b\":\"<b>\x01\"}";
        let looser = format!("{JSON}\nSecReadBodyLoosely On");
        for (body, left) in [
            (&broken[..], ".+<b>.{3}"),
            (b"[\"<b>\\x\"]", ".<b>.{4}"),
            (b"{'a':'<b>'}", ".'a':'<b>'."),
            (b"5 or 1=1", "5 or 1=1"),
            (b"\xff<b>", ".+<b>"),
        ] {
            check(&looser, &[("Content-Type", "application/json")], body, &[(2, "ARGS:json", left), (2, "REQBODY_ERROR", "0")]);
        }
    }

    /// The reader is chosen by a rule when the type of the body does not choose it.
    const JSON: &str = "SecAction \"id:99,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON\"";

    #[test]
    fn tells_the_local_time() {
        let parts = [
            (1, "TIME", "03:04:05"),
            (1, "TIME_DAY", "29"),
            (1, "TIME_HOUR", "03"),
            (1, "TIME_MIN", "04"),
            (1, "TIME_SEC", "05"),
            (1, "TIME_MON", "2"),
            (1, "TIME_WDAY", "2"),
            (1, "TIME_YEAR", "2000"),
        ];
        let mut p = program(&expect(&parts));
        // Makes it 29 February 2000, a Tuesday, whenever the test runs.
        p.settings.local_offset = |utc| 951_793_445 - utc as i64;
        assert_eq!(send_to(p, &[], "/", b"", b"").1, (1..=8).collect::<Vec<_>>());
        for (second, date) in [
            (-1, "1969-12-31-3"),
            (0, "1970-1-01-4"),
            (1_798_329_599, "2026-12-26-6"),
            (1_798_329_600, "2026-12-27-0"),
            (4_102_444_800, "2100-1-01-5"),
            (4_107_542_400, "2100-3-01-1"),
        ] {
            assert_eq!([Var::TimeYear, Var::TimeMon, Var::TimeDay, Var::TimeWday].map(|v| time(v, second)).join("-"), date);
        }
    }

    #[test]
    fn reads_every_form_of_a_target() {
        for (target, method, uri) in [
            ("/a?b#c", "GET", "/a?b"),
            ("//h/a", "GET", "//h/a"),
            ("http://h:80/a?b", "GET", "/a?b"),
            ("http://h", "GET", "/"),
            ("http://h?a", "GET", "/?a"),
            ("http://h", "OPTIONS", "*"),
            ("http:/a", "GET", "/a"),
            ("http:a", "GET", "http:a"),
            ("h:80", "CONNECT", "h:80"),
            ("1a:/b", "GET", "1a:/b"),
            ("*", "OPTIONS", "*"),
        ] {
            assert_eq!(origin_form(target.as_bytes(), method.as_bytes()), uri.as_bytes(), "{target}");
        }
    }

    #[test]
    fn writes_addresses_and_numbers_like_everybody_else() {
        for text in ["0.0.0.0", "9.10.99.100", "101.200.209.255", "255.255.255.255", "::1", "::ffff:10.0.0.1", "2001:db8::a:0:1"] {
            let mut out = Vec::new();
            write_address(text.parse().unwrap(), &mut out);
            assert_eq!(out, text.as_bytes());
        }
        let t = Inspection::default();
        for n in [0, 7, 10, 99, 100, -1, -10, i64::MAX, i64::MIN] {
            assert_eq!(t.bytes(Data::Number(n), &mut [0; 20]), n.to_string().as_bytes());
        }
    }

    #[test]
    fn knows_the_host() {
        let (_, ids, _) = send("SecRule SERVER_NAME \"@streq example.org\" \"id:1,pass\"", "/", b"", b"");
        assert_eq!(ids, [1]);
    }

    #[test]
    fn keeps_bodies_within_their_limits() {
        let rules = "SecRequestBodyLimit 4\nSecResponseBodyAccess On\nSecResponseBodyLimit 4\n\
                     SecRule ARGS:a \"@streq 12\" \"id:1,phase:2,pass\"\n\
                     SecRule INBOUND_DATA_ERROR|OUTBOUND_DATA_ERROR \"@eq 1\" \"id:2,phase:4,pass\"\n\
                     SecRule RESPONSE_BODY \"@streq abcd\" \"id:3,phase:4,pass\"\n";
        let (verdicts, ids, t) = send(rules, "/", b"a=123", b"abcde");
        assert_eq!((&verdicts[1], &verdicts[3], &ids[..]), (&Verdict::Deny(413), &Verdict::Deny(500), &[][..]));
        assert_eq!(t.refused(), Some("the response body is longer than SecResponseBodyLimit"));
        for more in ["SecRequestBodyLimitAction ProcessPartial\nSecResponseBodyLimitAction ProcessPartial", "SecRuleEngine DetectionOnly"] {
            let (verdicts, ids, t) = send(&format!("{rules}{more}"), "/", b"a=123", b"abcde");
            assert_eq!((&verdicts[..], &ids[..]), (&[const { Verdict::Pass }; 4][..], &[1, 2, 3][..]));
            assert_eq!(t.refused(), None);
        }
        let (verdicts, ids, _) = send(rules, "/", b"a=12", b"abcd");
        assert_eq!((&verdicts[..], &ids[..]), (&[const { Verdict::Pass }; 4][..], &[1, 3][..]));
    }

    #[test]
    fn a_second_content_type_hides_nothing() {
        let rules = "SecRule ARGS:a \"@streq 1\" \"id:1,phase:2,pass\"\nSecRule REQBODY_ERROR \"@eq 1\" \"id:2,phase:2,pass\"";
        let (form, parts) = ("application/x-www-form-urlencoded", "multipart/form-data; boundary=x");
        let part = "--x\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--x--\r\n";
        for (kind, body) in [(form, "a=1"), (parts, part)] {
            let ids = |kinds: &[&str]| send_as(kinds, rules, "/", body.as_bytes(), b"").1;
            assert_eq!(ids(&[kind]), [1]);
            assert_eq!(ids(&[kind, "text/plain"]), [1, 2]);
            assert_eq!(ids(&["text/plain", kind]), [1, 2]);
        }
    }

    #[test]
    fn keeps_ten_groups() {
        let rules = "SecAction \"id:1,phase:1,pass,nolog,setvar:tx.a=5,setvar:tx.b=5\"\n\
                     SecRule ARGS \"@rx (1)(2)(3)(4)(5)(6)(7)(8)(9)(a)(b)(c)(d)\" \"id:2,phase:1,pass,capture\"\n\
                     SecRule TX:a|TX:b \"!@eq 5\" \"id:3,phase:1,pass\"\nSecRule TX:9 \"@streq 9\" \"id:4,phase:1,pass\"";
        assert_eq!(send(rules, "/?x=123456789abcd", b"", b"").1, [2, 4]);
    }

    #[test]
    fn a_chain_runs_only_for_texts_that_decide_it() {
        let rules = "SecAction \"id:1,phase:1,pass,nolog,setvar:'tx.bad=/proxy/ /lock/'\"\n\
                     SecRule ARGS_NAMES \"@rx ^.*$\" \"id:2,phase:1,pass,capture,t:lowercase,setvar:'tx.n_%{tx.0}=/%{tx.0}/',chain\"\n\
                     SecRule TX:/^n_/ \"@within %{tx.bad}\"\n\
                     SecRule ARGS \"@rx ^.*$\" \"id:3,phase:1,pass,capture,setvar:'tx.last=%{tx.0}',chain\"\n\
                     SecRule TX:last \"@streq 2\"\n\
                     SecRule TX:/parts*/ \"@rx .\" \"id:4,phase:1,pass\"";
        for (target, ids, runs) in [
            ("/?Host=1&Accept=1", &[][..], 0),
            ("/?Host=1&PROXY=1&Accept=1", &[2], 1),
            // The last value counts.
            ("/?a=1&b=2", &[3], 1),
            ("/?a=2&b=1", &[], 1),
            // Another rule finds the variable.
            ("/?Host=1&my_Parts=1", &[4], 1),
        ] {
            let (_, found, t) = send(rules, target, b"", b"");
            assert_eq!((&found[..], t.hits.rules.iter().count()), (ids, runs), "{target}");
        }
    }

    #[test]
    fn a_jump_that_sees_nothing_skips_nothing() {
        let rules = "SecAction \"id:1,phase:1,pass,nolog,setvar:tx.a=0\"\n\
                     SecRule ARGS:x \"@eq 1\" \"id:2,phase:1,pass,nolog,ctl:ruleRemoveTargetById=3;TX:a\"\n\
                     SecRule TX:a \"@eq 0\" \"id:3,phase:2,pass,nolog,skipAfter:END\"\n\
                     SecRule ARGS:x \"@ge 0\" \"id:4,phase:2,pass\"\nSecMarker END";
        assert_eq!(send(rules, "/?x=1", b"", b"").1, [4]);
        assert!(send(rules, "/?x=2", b"", b"").1.is_empty());
    }

    #[test]
    fn refuses_more_text_than_it_can_hold() {
        let body = [b"a=".to_vec(), vec![b'.'; FULL * 2 / 3]].concat();
        let rules = "SecRequestBodyNoFilesLimit 100000000\nSecRule REQUEST_BODY|ARGS nothing \"id:1,phase:2,pass\"\n";
        assert_eq!(send(rules, "/", &body, b"").0[1], Verdict::Deny(413));
        assert_eq!(send(&rules.replace("REQUEST_BODY|", ""), "/", &body, b"").0[1], Verdict::Pass);
    }

    /// PCRE2 itself would read each of these for seconds or minutes.
    #[test]
    fn patterns_of_the_administrator_end_in_time() {
        let runs = [vec![b'a'; 4000], vec![b'!']].concat().repeat(60);
        let bodies = [[b"a=".to_vec(), vec![b'a'; 900_000], b"!%3D".to_vec()].concat(), [b"a=", &runs[..], b"%3D"].concat()];
        for (pattern, body) in [(r"(?!x)\w+=", &bodies[0]), (r"\w+(?!x)=", &bodies[1]), (r"(?:\w+ ?)+(?!x)=", &bodies[1])] {
            let rules = format!("SecRule ARGS \"@rx {pattern}\" \"id:1,phase:2,deny,status:406\"");
            let begin = Instant::now();
            let (verdicts, _, t) = send(&rules, "/", body, b"");
            let exceeds = t.regex_limit || t.refused().is_some_and(|why| why.contains("take too long"));
            assert!(exceeds && verdicts[1] != Verdict::Deny(406), "{pattern}: {verdicts:?}");
            assert!(begin.elapsed() < Duration::from_secs(5), "{pattern} took {:?}", begin.elapsed());
            // Nothing that comes behind it gets through unread.
            let more = format!("{rules}\nSecRule ARGS:a \"@rx ^(?!b)a\" \"id:2,phase:2,deny,status:407\"");
            assert!(matches!(send(&more, "/", body, b"").0[1], Verdict::Deny(403 | 407)), "{pattern}");
            let watched = format!("{more}\nSecRuleEngine DetectionOnly");
            let (verdicts, _, t) = send(&watched, "/", body, b"");
            assert!(verdicts[1] == Verdict::Pass && t.would_refuse(), "{pattern}: {verdicts:?}");
        }
        // A long value that is no work for the pattern does not get past it, and one that it cannot take up again is refused.
        let padded = [b"a=".to_vec(), vec![b'a'; 9000], vec![b'.'; 50_000], b"evil%3D".to_vec()].concat();
        for (pattern, status) in [(r"evil(?!x)=", 406), (r"(?:\\G.|evil(?!x))=", 403)] {
            let rules = format!("SecRule ARGS \"@rx {pattern}\" \"id:1,phase:2,deny,status:406\"");
            assert_eq!(send(&rules, "/", &padded, b"").0[1], Verdict::Deny(status), "{pattern}");
        }
        // The next request has all the time again, and a value that can be read is.
        let rules = "SecRule ARGS \"@rx (?!x)\\w+=\" \"id:1,phase:2,deny,status:406\"";
        assert_eq!(send(rules, "/", b"a=aaa!%3D", b"").0[1], Verdict::Pass);
        assert_eq!(send(rules, "/", &[b"a=".to_vec(), vec![b'!'; 900_000], b"a%3D".to_vec()].concat(), b"").0[1], Verdict::Deny(406));
    }

    /// A request can bring a pattern and hundreds of values for it.
    #[test]
    fn a_pattern_that_comes_with_a_request_is_read_once() {
        let many = |pattern: &str, value: &str| format!("find={pattern}{}", format!("&a={value}").repeat(900)).into_bytes();
        let rule = |more: &str| format!("SecRule ARGS:a \"@rx %{{ARGS.find}}\" \"id:1,phase:2,deny,status:406{more}\"");
        let begin = Instant::now();
        assert_eq!(send(&rule(""), "/", &many(r"(\w{50}){40}", "b"), b"").0[1], Verdict::Pass);
        assert!(begin.elapsed() < Duration::from_secs(5), "it took {:?}", begin.elapsed());
        assert_eq!(send(&rule(""), "/", &many("^b$", "b"), b"").0[1], Verdict::Deny(406));
        assert_eq!(send(&rule(""), "/", &many("(", "b"), b"").0[1], Verdict::Pass);
        // A long value is read in parts, and a match can stand anywhere in it.
        for at in [0, 4094, 4095, 4096, 4097, 20_000, 60_000] {
            let body = [b"find=(x)(y$|z)&a=".to_vec(), vec![b'-'; at], b"xy".to_vec()].concat();
            let (verdicts, _, t) = send(&rule(",capture,setvar:tx.found=%{tx.1}%{tx.2}"), "/", &body, b"");
            assert_eq!(verdicts[1], Verdict::Deny(406), "at {at}");
            drop(t);
            let more = [&body[..], b"-"].concat();
            assert_eq!(send(&rule(""), "/", &more, b"").0[1], Verdict::Pass, "at {at}");
        }
    }

    #[test]
    fn knows_the_phases_that_can_take_long() {
        let slow = |rules: &str| {
            let f = Firewall::new(program(rules));
            (1..=PHASES).filter(|phase| f.is_slow(*phase)).collect::<Vec<_>>()
        };
        assert_eq!(slow("SecRule ARGS \"@rx ^a\" \"id:1,phase:2,deny\"\nSecRule ARGS:/^a/ b \"id:2,phase:1,deny\""), [0; 0]);
        assert_eq!(slow("SecRule ARGS \"@rx (?!a)b\" \"id:1,phase:2,deny\""), [2]);
        assert_eq!(
            slow("SecRule ARGS \"@rx %{ARGS.a}\" \"id:1,phase:1,deny\"\nSecRule RESPONSE_BODY \"@rx (a)\\1\" \"id:2,phase:4,deny\""),
            [1, 4]
        );
        assert_eq!(slow("SecRule ARGS:/^(?!a)/ b \"id:1,phase:2,deny\""), [2]);
        assert_eq!(slow("SecRule ARGS a \"id:1,phase:2,deny,chain\"\nSecRule ARGS \"@inspectFile /bin/true\""), [2]);
        // The OWASP rules run where the visitors are served, and have to stay fast there.
        let f =
            Firewall::new(load(Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/crs/jetgate.conf"))).unwrap_or_else(|e| panic!("{}", e[0])));
        assert!((1..=PHASES).all(|phase| !f.is_slow(phase)));
    }

    #[test]
    fn answers_with_the_status_of_a_chain() {
        let rules = "SecRule ARGS a \"id:1,phase:1,status:404,redirect:/b,chain\"\nSecRule ARGS b";
        assert_eq!(send(rules, "/?x=ab", b"", b"").0[0], Verdict::Redirect(302, b"/b".to_vec()));
        assert_eq!(send(&format!("{rules} \"status:308\""), "/?x=ab", b"", b"").0[0], Verdict::Redirect(308, b"/b".to_vec()));
    }
}
