//! The audit log of ModSecurity: a record of a request, its answer and what the rules found.
//! The rules say what a record holds and who gets one. Opening the files and writing to them is up to the server.
use crate::{
    engine::{Event, Inspection, time},
    pattern::Pattern,
    program::{Mode, Program},
    transform,
    vars::Var,
};
use std::{
    borrow::Cow,
    fmt::Display,
    io::Write,
    net::{IpAddr, SocketAddr},
};

/// `SecAuditEngine`: which requests get a record.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Engine {
    #[default]
    Off,
    On,
    /// Those that a rule with `auditlog` matched, and those with a status that `SecAuditLogRelevantStatus` names.
    RelevantOnly,
}

impl Engine {
    pub(crate) fn parse(value: &str) -> Result<Self, String> {
        match &value.to_ascii_lowercase()[..] {
            "on" => Ok(Self::On),
            "off" => Ok(Self::Off),
            "relevantonly" => Ok(Self::RelevantOnly),
            _ => Err(format!("{value:?} is not On, Off or RelevantOnly")),
        }
    }
}

/// `SecAuditLogType`: where a record goes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Kind {
    /// All records in one file.
    #[default]
    Serial,
    /// A file for each record.
    Concurrent,
    /// To another server. This is not supported, so no request gets a record.
    Https,
}

impl Kind {
    pub(crate) fn parse(value: &str) -> Result<Self, String> {
        match &value.to_ascii_lowercase()[..] {
            "serial" => Ok(Self::Serial),
            "concurrent" | "parallel" => Ok(Self::Concurrent),
            "https" => Ok(Self::Https),
            _ => Err(format!("{value:?} is not Serial or Concurrent")),
        }
    }
}

/// The sections of a record, one bit for each letter from `A` on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Parts(u32);

impl Parts {
    const LETTERS: &[u8] = b"ABCDEFGHIJKZ";

    fn of(letters: &[u8]) -> Self {
        Self(letters.iter().fold(0, |bits, l| bits | 1 << (l - b'A')))
    }

    /// Whether the section with this capital letter is wanted.
    pub fn has(self, letter: u8) -> bool {
        self.0 & Self::of(&[letter]).0 != 0
    }

    /// Reads `ABCFHZ`, `+E` or `-C`: the parts that stay if they are there, and those that are added.
    pub(crate) fn edit(text: &str) -> Result<(Self, Self), String> {
        let (sign, letters) = match text.as_bytes() {
            [sign @ (b'+' | b'-'), letters @ ..] => (Some(*sign), letters),
            letters => (None, letters),
        };
        if letters.is_empty() || !letters.iter().all(|l| Self::LETTERS.contains(l)) {
            return Err(format!("{text:?} is not a list of parts, such as ABCFHZ, +E or -C"));
        }
        let (named, frame) = (Self::of(letters), Self::of(b"AZ"));
        match (sign, named.0 & frame.0) {
            (Some(b'+'), _) => Ok((Self(!0), named)),
            (Some(_), 0) => Ok((Self(!named.0), Self(0))),
            (None, both) if both == frame.0 => Ok((Self(0), named)),
            _ => Err(format!("{text:?} leaves out A or Z, which every record needs, as in ABCFHZ")),
        }
    }

    pub(crate) fn edited(self, (kept, added): (Self, Self)) -> Self {
        Self(self.0 & kept.0 | added.0)
    }
}

/// Reads a pattern for the status of an answer. The usual one, `^(?:5|4(?!04))`, looks ahead, and patterns cannot do that
/// here. A status is short, so a list of everything that may follow instead says the same.
pub(crate) fn statuses(pattern: &str) -> Result<Pattern, String> {
    let mut depth = 1;
    let mut closes = |c| {
        depth += i32::from(c == '(') - i32::from(c == ')');
        depth == 0
    };
    let ahead = pattern.split_once("(?!").and_then(|(before, rest)| {
        let end = rest.find(&mut closes)?;
        Some((before, &rest[..end], &rest[end + 1..]))
    });
    let Some((before, never, rest)) = ahead.filter(|a| is_last(a.2)) else { return Pattern::new(pattern) };
    let never = Pattern::new(&format!("^(?:{never})"))?;
    let numbers = (1..=3).flat_map(|n| (0..10_u32.pow(n)).map(move |i| format!("{i:0>width$}", width = n as usize)));
    let ends = std::iter::once(String::new()).chain(numbers).filter(|e| !never.is_match(e.as_bytes()));
    statuses(&format!("{before}(?:{})${rest}", ends.collect::<Vec<_>>().join("|")))
}

/// Whether a pattern may end before `rest`: there are only other choices and the ends of groups in it.
fn is_last(rest: &str) -> bool {
    let (mut depth, mut is_other) = (0, false);
    rest.chars().all(|c| {
        match c {
            '|' if depth == 0 => is_other = true,
            ')' if depth == 0 => is_other = false,
            '(' if is_other => depth += 1,
            ')' => depth -= 1,
            _ => return is_other,
        }
        true
    })
}

/// What the rule files say about the audit log.
pub struct Audit {
    pub engine: Engine,
    /// It is on, or a rule can turn it on.
    pub is_possible: bool,
    pub parts: Parts,
    /// An answer with such a status is worth a record, also when no rule matched.
    pub relevant: Option<Pattern>,
    pub kind: Kind,
    pub is_json: bool,
    /// `SecAuditLog` and `SecAuditLog2`, as the rule file has them.
    pub file: Option<String>,
    pub second: Option<String>,
    /// `SecAuditLogStorageDir`, the folder for the files of `Concurrent`.
    pub folder: Option<String>,
    pub file_mode: u32,
    pub folder_mode: u32,
    /// The rule sets that are loaded, with their versions: `SecComponentSignature`.
    pub components: Vec<String>,
}

impl Audit {
    /// What somebody should know who wants an audit log and does not get one.
    pub(crate) fn trouble(&self) -> Option<String> {
        let programs = [&self.file, &self.second].into_iter().flatten().any(|file| file.starts_with('|'));
        let text = match self.kind {
            _ if programs => "SecAuditLog: jetgate does not start programs, so it needs a file there",
            Kind::Serial if self.file.is_none() => "SecAuditEngine is on, and SecAuditLog does not name a file, so there is no audit log",
            Kind::Concurrent if self.folder.is_none() => {
                "SecAuditLogType Concurrent needs a folder in SecAuditLogStorageDir, so there is no audit log"
            }
            _ => return None,
        };
        Some(text.to_owned())
    }
}

impl Default for Audit {
    fn default() -> Self {
        Self {
            is_possible: false,
            engine: Engine::Off,
            parts: Parts::of(b"ABCFHZ"),
            relevant: None,
            kind: Kind::Serial,
            is_json: false,
            file: None,
            second: None,
            folder: None,
            file_mode: 0o640,
            folder_mode: 0o750,
            components: Vec::new(),
        }
    }
}

/// What the server knows about a request and its answer.
pub struct About<'a> {
    /// Letters and digits that the server makes at random. They mark where a section begins, so nobody who sends a
    /// request may know them in advance.
    pub id: &'a str,
    /// Seconds since 1970.
    pub time: u64,
    pub client: SocketAddr,
    pub server: SocketAddr,
    pub method: &'a [u8],
    pub target: &'a [u8],
    /// `HTTP/1.1`
    pub protocol: &'a [u8],
    pub headers: &'a [(&'a [u8], &'a [u8])],
    pub status: u16,
    pub answer_headers: &'a [(&'a [u8], &'a [u8])],
}

impl<'a> About<'a> {
    /// The host that was asked for, without its port.
    fn host(&self) -> &'a [u8] {
        let host = self.headers.iter().find(|(name, _)| name.eq_ignore_ascii_case(b"host")).map_or(&b""[..], |h| h.1);
        let port = host.iter().rposition(|b| *b == b':').filter(|at| host[at + 1..].iter().all(u8::is_ascii_digit));
        &host[..port.unwrap_or(host.len())]
    }

    fn method(&self) -> &'a [u8] {
        if self.method.is_empty() { b"-" } else { self.method }
    }

    /// The parts of the time in UTC: the name of the day, day, month, time and year.
    fn moment(&self) -> [String; 5] {
        const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
        const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
        let part = |var| time(var, self.time as i64);
        let number = |var| part(var).parse::<usize>().unwrap_or_default();
        let (day, month) = (DAYS[number(Var::TimeWday) % 7], MONTHS[(number(Var::TimeMon) + 11) % 12]);
        [day.into(), part(Var::TimeDay), month.into(), part(Var::Time), part(Var::TimeYear)]
    }
}

fn borrowed<'a>(lines: &'a [(&'a [u8], Cow<[u8]>)]) -> Vec<(&'a [u8], &'a [u8])> {
    lines.iter().map(|(name, value)| (*name, &**value)).collect()
}

/// Adds the record of a request to `out`, in the form that `SecAuditLogFormat` asks for. Passwords and the like are left out of it.
pub fn write(p: &Program, t: &Inspection, about: &About, out: &mut Vec<u8>) {
    let (secrets, separator) = (&p.settings.secrets, p.settings.separator);
    let target = secrets.target(about.target, separator);
    let sent: Vec<_> = about.headers.iter().map(|(name, value)| (*name, secrets.header(name, value, separator))).collect();
    let got: Vec<_> = about.answer_headers.iter().map(|(name, value)| (*name, secrets.answer_header(name, value, separator))).collect();
    let body = secrets.body(&t.sent, t.has_form(), separator);
    let about = About { target: &target, headers: &borrowed(&sent), answer_headers: &borrowed(&got), ..*about };
    let write = if p.settings.audit.is_json { json } else { native };
    write(p, t, &about, &body, out);
}

/// The line about a record that has a file of its own, for `SecAuditLog`.
pub fn index(t: &Inspection, about: &About, p: &Program, file: &str, record: &[u8]) -> Vec<u8> {
    let (secrets, separator) = (&p.settings.secrets, p.settings.separator);
    let header = |wanted: &[u8]| {
        let line = about.headers.iter().find(|(name, _)| name.eq_ignore_ascii_case(wanted));
        let mut out = Vec::new();
        line.iter().for_each(|(name, value)| escape(&secrets.header(name, value, separator), |b| b == b'"' || is_odd(b), &mut out));
        if out.is_empty() { b"-".to_vec() } else { out }
    };
    let [_, day, month, time, year] = about.moment();
    let mut out = header(b"host");
    _ = write!(out, " {} - [{day}/{month}/{year}:{time} +0000] \"", ip(about.client));
    let line = [about.method(), &secrets.target(about.target, separator), about.protocol].join(&b' ');
    escape(&line, |b| b == b'"' || is_odd(b), &mut out);
    _ = write!(out, "\" {} {} ", about.status, t.received.len());
    out.extend_from_slice(&[&header(b"referer")[..], b" \"", &header(b"user-agent"), b"\" "].concat());
    _ = write!(out, "{} - {file} 0 {} md5:", about.id, record.len());
    transform::md5(record).iter().for_each(|b| _ = write!(out, "{b:02x}"));
    out.push(b'\n');
    out
}

fn native(p: &Program, t: &Inspection, about: &About, body: &[u8], out: &mut Vec<u8>) {
    let answer = &t.received[..];
    for part in Parts::LETTERS.iter().copied().filter(|l| t.parts.has(*l)) {
        if part == b'C' && body.is_empty() || part == b'E' && answer.is_empty() {
            continue;
        }
        _ = writeln!(out, "---{}---{}--", about.id, char::from(part));
        match part {
            b'A' => {
                let [_, day, month, time, year] = about.moment();
                let (client, server) = (about.client, about.server);
                _ = write!(out, "[{day}/{month}/{year}:{time} +0000] {} ", about.id);
                _ = writeln!(out, "{} {} {} {}", ip(client), client.port(), ip(server), server.port());
                continue;
            }
            b'B' => {
                out.extend_from_slice(&[about.method(), about.target, about.protocol].join(&b' '));
                out.push(b'\n');
                lines(about.headers, out);
            }
            b'C' => {
                out.extend_from_slice(body);
                out.push(b'\n');
            }
            b'E' => {
                escape(answer, is_odd, out);
                out.push(b'\n');
            }
            b'F' => {
                out.extend_from_slice(about.protocol);
                _ = writeln!(out, " {}", about.status);
                lines(about.answer_headers, out);
            }
            b'H' => {
                t.audited(p).for_each(|e| finding_line(p, t, about, e, out));
                if let Some(reason) = t.refused() {
                    _ = writeln!(out, "ModSecurity: Access denied with code {}. {reason}", about.status);
                }
            }
            // ModSecurity 3 has nothing to say in the others either.
            _ => {}
        }
        out.push(b'\n');
    }
}

fn lines(headers: &[(&[u8], &[u8])], out: &mut Vec<u8>) {
    for (name, value) in headers {
        out.extend_from_slice(&[*name, *value].join(&b": "[..]));
        out.push(b'\n');
    }
}

/// Writes what a rule found as a line of part H.
fn finding_line(p: &Program, t: &Inspection, about: &About, e: &Event, out: &mut Vec<u8>) {
    let rule = &p.rules[e.rule];
    let mut line = Vec::new();
    if e.denies {
        let phase = p.starts.iter().position(|end| e.rule < *end).unwrap_or_default();
        _ = write!(line, "ModSecurity: Access denied with code {} (phase {phase}). ", about.status);
    } else {
        line.extend_from_slice(b"ModSecurity: Warning. ");
    }
    line.extend_from_slice(t.bytes_of(e.found));
    let mut field = |name: &str, value: &[u8]| {
        _ = write!(line, " [{name} \"");
        escape(value, |b| matches!(b, b'"' | b'\\') || is_odd(b), &mut line);
        line.extend_from_slice(b"\"]");
    };
    let mut data = Vec::new();
    cut(t.bytes_of(e.data), 200, &mut data);
    field("file", rule.place.file.display().to_string().as_bytes());
    field("line", rule.place.line.to_string().as_bytes());
    field("id", rule.id.to_string().as_bytes());
    field("rev", b"");
    field("msg", t.bytes_of(e.message));
    field("data", &data);
    field("severity", rule.severity.unwrap_or_default().to_string().as_bytes());
    field("ver", rule.version.as_bytes());
    field("maturity", b"0");
    field("accuracy", b"0");
    rule.tags.iter().for_each(|tag| field("tag", tag.as_bytes()));
    let path = about.target.split(|b| *b == b'?').next().unwrap_or_default();
    field("hostname", about.host());
    field("uri", &path[..path.len().min(200)]);
    field("unique_id", about.id.as_bytes());
    field("ref", b"");
    // The parameter of the operator may have line ends in it.
    escape(&line, is_odd, out);
    out.push(b'\n');
}

fn json(p: &Program, t: &Inspection, about: &About, body: &[u8], out: &mut Vec<u8>) {
    const JETGATE: &str = concat!("jetgate v", env!("CARGO_PKG_VERSION"));
    let parts = t.parts;
    let [weekday, day, month, time, year] = about.moment();
    out.extend_from_slice(b"{\"transaction\":{");
    let mut j = Json(out);
    j.text("client_ip", ip(about.client).to_string());
    j.text("time_stamp", format!("{weekday} {month} {:>2} {time} {year}", day.trim_start_matches('0')));
    j.text("server_id", "");
    j.plain("client_port", about.client.port());
    j.text("host_ip", ip(about.server).to_string());
    j.plain("host_port", about.server.port());
    j.text("unique_id", about.id);
    j.plain("is_interrupted", t.is_interrupted());

    j.open("request", b'{');
    j.text("method", about.method());
    j.text("http_version", about.protocol.strip_prefix(b"HTTP/").unwrap_or(about.protocol));
    j.text("hostname", about.host());
    j.text("uri", about.target);
    if parts.has(b'C') {
        j.text("body", readable(body));
    }
    if parts.has(b'B') {
        j.open("headers", b'{');
        about.headers.iter().for_each(|(name, value)| j.text(readable(name), readable(value)));
        j.close(b"}");
    }
    j.close(b"}");

    j.open("response", b'{');
    if parts.has(b'E') {
        j.text("body", &t.received);
    }
    j.plain("http_code", about.status);
    if parts.has(b'F') {
        j.open("headers", b'{');
        about.answer_headers.iter().for_each(|(name, value)| j.text(name, value));
        j.close(b"}");
    }
    j.close(b"}");

    if parts.has(b'H') {
        let mode = match t.mode {
            Mode::On => "Enabled",
            Mode::Off => "Disabled",
            Mode::DetectionOnly => "DetectionOnly",
        };
        j.open("producer", b'{');
        j.text("modsecurity", JETGATE);
        j.text("connector", JETGATE);
        j.text("secrules_engine", mode);
        j.open("components", b'[');
        p.settings.audit.components.iter().for_each(|c| j.string(c.as_bytes()));
        j.close(b"]}");
        j.open("messages", b'[');
        for e in t.audited(p) {
            let rule = &p.rules[e.rule];
            j.comma();
            j.0.push(b'{');
            j.text("message", t.bytes_of(e.message));
            j.open("details", b'{');
            j.text("match", t.bytes_of(e.found));
            j.text("reference", "");
            j.text("ruleId", rule.id.to_string());
            j.text("file", rule.place.file.display().to_string());
            j.text("lineNumber", rule.place.line.to_string());
            j.text("data", readable(t.bytes_of(e.data)));
            j.text("severity", rule.severity.unwrap_or_default().to_string());
            j.text("ver", &rule.version);
            j.text("rev", "");
            j.open("tags", b'[');
            rule.tags.iter().for_each(|tag| j.string(tag.as_bytes()));
            j.close(b"]");
            j.text("maturity", "0");
            j.text("accuracy", "0");
            j.close(b"}}");
        }
        j.close(b"]");
    }
    j.close(b"}}\n");
}

/// Writes JSON that stays valid and on one line, whatever bytes a stranger has sent.
struct Json<'a>(&'a mut Vec<u8>);

impl Json<'_> {
    fn comma(&mut self) {
        if !matches!(self.0.last(), Some(b'{' | b'[' | b':')) {
            self.0.push(b',');
        }
    }

    /// A control character becomes `\u000a`. A byte that is not UTF-8 becomes the four characters `\xff`, whose
    /// backslash is escaped like any other: JSON has no way to write a byte.
    fn string(&mut self, text: &[u8]) {
        self.comma();
        self.0.push(b'"');
        for chunk in text.utf8_chunks() {
            for b in chunk.valid().bytes() {
                match b {
                    b'"' | b'\\' => self.0.extend_from_slice(&[b'\\', b]),
                    b'\n' => self.0.extend_from_slice(b"\\n"),
                    b'\r' => self.0.extend_from_slice(b"\\r"),
                    b'\t' => self.0.extend_from_slice(b"\\t"),
                    0..0x20 => _ = write!(self.0, "\\u{b:04x}"),
                    _ => self.0.push(b),
                }
            }
            chunk.invalid().iter().for_each(|b| _ = write!(self.0, "\\\\x{b:02x}"));
        }
        self.0.push(b'"');
    }

    fn key(&mut self, name: impl AsRef<[u8]>) {
        self.string(name.as_ref());
        self.0.push(b':');
    }

    fn text(&mut self, name: impl AsRef<[u8]>, value: impl AsRef<[u8]>) {
        self.key(name);
        self.string(value.as_ref());
    }

    /// A number, `true` or `false`.
    fn plain(&mut self, name: &str, value: impl Display) {
        self.key(name);
        _ = write!(self.0, "{value}");
    }

    fn open(&mut self, name: &str, bracket: u8) {
        self.key(name);
        self.0.push(bracket);
    }

    fn close(&mut self, brackets: &[u8]) {
        self.0.extend_from_slice(brackets);
    }
}

/// What a rule found, in the words that tools for these logs look for.
pub(crate) fn finding(operator: &str, param: &[u8], name: &[u8], value: &[u8]) -> Vec<u8> {
    /// How ModSecurity spells them. A rule file may do it in another way.
    const OPERATORS: &[&str] = &[
        "BeginsWith",
        "Contains",
        "ContainsWord",
        "DetectSQLi",
        "DetectXSS",
        "EndsWith",
        "Eq",
        "Ge",
        "Gt",
        "IpMatch",
        "IpMatchF",
        "IpMatchFromFile",
        "Le",
        "Lt",
        "NoMatch",
        "Pm",
        "PmF",
        "PmFromFile",
        "Rbl",
        "Rx",
        "RxGlobal",
        "StrEq",
        "StrMatch",
        "UnconditionalMatch",
        "ValidateByteRange",
        "ValidateUrlEncoding",
        "ValidateUtf8Encoding",
        "VerifyCC",
        "Within",
    ];
    let is_quote = |b| b == b'"';
    let is_hidden = |b| is_quote(b) || is_odd(b);
    let operator = OPERATORS.iter().find(|o| o.eq_ignore_ascii_case(operator)).unwrap_or(&operator);
    let mut out = format!("Matched \"Operator `{operator}' with parameter `").into_bytes();
    let mut short = Vec::new();
    cut(param, 200, &mut short);
    escape(&short, is_quote, &mut out);
    out.extend_from_slice(b"' against variable `");
    escape(name, is_hidden, &mut out);
    out.extend_from_slice(b"' (Value: `");
    short.clear();
    cut(value, 100, &mut short);
    escape(&short, is_hidden, &mut out);
    out.extend_from_slice(b"' )");
    out
}

/// Writes the start of a text, and how much of it is missing.
fn cut(text: &[u8], most: usize, out: &mut Vec<u8>) {
    out.extend_from_slice(&text[..text.len().min(most)]);
    if text.len() > most {
        _ = write!(out, " ({} characters omitted)", text.len() - most);
    }
}

fn is_odd(b: u8) -> bool {
    !(0x20..0x7f).contains(&b)
}

/// Writes the bytes that `is_odd` picks as `\xff`.
fn escape(text: &[u8], is_odd: impl Fn(u8) -> bool, out: &mut Vec<u8>) {
    for b in text {
        if is_odd(*b) { _ = write!(out, "\\x{b:02x}") } else { out.push(*b) }
    }
}

fn readable(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    escape(text, is_odd, &mut out);
    out
}

fn ip(address: SocketAddr) -> IpAddr {
    address.ip().to_canonical()
}
