//! Applications that speak FastCGI, as PHP does, uwsgi or SCGI. What they are told, and what they answer in place of a head as HTTP has it.
use super::{ANSWER_HEAD, Plan, fault::Fault, memcached, replace::Changes};
use crate::{
    application::sticky,
    http::{self, Field, Names, hop_by_hop, write_field},
    known::{Known, behind},
    numbers::Reason,
    part::{Part, Text as Bytes},
    say::{self, Level},
    tags,
};
use config::{
    model::{App, Dialect, Fcgi},
    value::{Text, Value},
};
use fastcgi::{MAX_RECORD, Params, Reader, body_end, stdin};
use std::{
    cell::Cell,
    io::{self, ErrorKind, Write},
};

/// The most that is kept of what a script writes for the log.
const LOG: usize = 64 * 1024;

/// One thing that a script is told about each request.
pub struct Param {
    name: Vec<u8>,
    what: What,
    /// It is left out if there is nothing to say.
    only_if_there: bool,
}

enum What {
    Text(Text),
    /// The method, or GET for a page that others may get too.
    Method,
    /// The path of the script, the file that belongs to it, and what follows it in the path.
    Script,
    File,
    Rest,
    Folder,
}

/// What every script is told, as other servers do it, and what the configuration says. Headers that become a param of their own are left
/// out of the others.
pub fn params(fcgi: &Fcgi, replaced: &mut Names) -> Vec<Param> {
    let is = |value: Value| What::Text(Text::from(value));
    let fixed = |text: &str| What::Text(Text::fixed(text));
    // Behind uwsgi and SCGI, one program has all the pages. It finds them by PATH_INFO, and SCRIPT_NAME says where it begins.
    let is_one = fcgi.dialect != Dialect::FastCgi && fcgi.split.is_none() && fcgi.index.is_none();
    let (path, script, rest) = match is_one {
        true => (fixed(""), fixed(""), is(Value::Path)),
        false => (What::File, What::Script, What::Rest),
    };
    let usual = [
        ("SCRIPT_FILENAME", path, true),
        ("SCRIPT_NAME", script, false),
        ("PATH_INFO", rest, true),
        ("DOCUMENT_ROOT", What::Folder, true),
        ("DOCUMENT_URI", is(Value::Path), false),
        ("REQUEST_METHOD", What::Method, false),
        ("REQUEST_URI", is(Value::Uri), false),
        ("QUERY_STRING", is(Value::Query), false),
        ("CONTENT_TYPE", is(Value::Header("content-type".to_owned())), true),
        ("REMOTE_ADDR", is(Value::Client), false),
        ("REMOTE_PORT", is(Value::ClientPort), false),
        ("REMOTE_USER", is(Value::User), true),
        ("SERVER_ADDR", is(Value::FrontAddress), false),
        ("SERVER_PORT", is(Value::FrontPort), false),
        ("SERVER_NAME", is(Value::Host), false),
        ("SERVER_PROTOCOL", is(Value::Protocol), false),
        ("SERVER_SOFTWARE", fixed(concat!("jetgate/", env!("CARGO_PKG_VERSION"))), false),
        ("GATEWAY_INTERFACE", fixed("CGI/1.1"), false),
        ("REQUEST_SCHEME", is(Value::Scheme), false),
        ("HTTPS", is(Value::Https), true),
        // PHP as a CGI program refuses to work without it.
        ("REDIRECT_STATUS", fixed("200"), false),
    ];
    let is_own = |name: &str| fcgi.params.iter().any(|(own, ..)| own == name);
    let usual = usual.into_iter().filter(|(name, ..)| !is_own(name));
    let mut all: Vec<Param> = usual.map(|(name, what, only_if_there)| Param { name: name.into(), what, only_if_there }).collect();
    for (n, (name, text, only_if_there)) in fcgi.params.iter().enumerate() {
        if let Some(header) = name.strip_prefix("HTTP_") {
            replaced.add(&header.replace('_', "-"));
        }
        // The last one of a name holds.
        if fcgi.params[n + 1..].iter().all(|(later, ..)| later != name) {
            all.push(Param { name: name.as_bytes().into(), what: What::Text(text.clone()), only_if_there: *only_if_there });
        }
    }
    all
}

/// The file of a script as the application sees it.
fn file(known: &Known, fcgi: &Fcgi, script: &[u8], out: &mut Vec<u8>) {
    let Some(root) = &fcgi.root else { return out.extend_from_slice(&known.file(script).unwrap_or_default()) };
    if folder(known, root, out).is_none() {
        return;
    }
    let skip = known.area.settings.root.as_ref().filter(|_| !fcgi.is_whole).map_or(0, |folder| folder.skip);
    let Some(rest) = behind(script, skip) else { return out.clear() };
    if out.last() != Some(&b'/') {
        out.push(b'/');
    }
    out.extend_from_slice(rest.strip_prefix(b"/").unwrap_or(rest));
}

/// Writes the folder of the scripts. The root itself keeps its slash. Writes nothing if a value does not lead to a folder.
fn folder(known: &Known, root: &Text, out: &mut Vec<u8>) -> Option<()> {
    known.folder(root, out)?;
    if out.is_empty() {
        out.push(b'/');
    }
    Some(())
}

/// Writes a request: what the script is told, and the body if all of it is here. Or the status for the visitor, if the protocol has no way
/// to say that.
pub fn request(plan: &Plan<'_>, app: &App, fcgi: &Fcgi, whole: bool) -> Result<Bytes, u16> {
    let known = &plan.known;
    let ready = known.setup.ready(known.area);
    let replaced = known.replaced(plan.asks_page);
    super::tell_about_front(known);
    let length = match plan.body {
        _ if known.gets => None,
        http::Body::NONE if known.is_safe() => None,
        _ if whole => Some(plan.held.len() as u64),
        http::Body::Length(length) => Some(length),
        _ => None,
    };
    let mut out = Bytes::new();
    let mut params = match fcgi.dialect {
        Dialect::FastCgi => Params::fastcgi(plan.number, length, fcgi.keeps, &mut out),
        // These are told a length in any case.
        Dialect::Uwsgi => Params::uwsgi(fcgi.modifiers, length.unwrap_or_default(), &mut out),
        Dialect::Scgi => Params::scgi(length.unwrap_or_default(), &mut out),
        // It is asked for a page, and told nothing else.
        Dialect::Memcached => {
            for piece in [&b"get "[..], &plan.key, b"\r\n"] {
                out.extend_from_slice(piece);
            }
            return Ok(out);
        }
    };
    let (script, rest) = known.script();
    let mut value = Bytes::new();
    for param in &ready.params {
        value.clear();
        match &param.what {
            What::Text(text) => known.fill(text, &mut value),
            What::Method => value.extend_from_slice(if plan.asks_page { b"GET" } else { known.method() }),
            What::Script => value.extend_from_slice(&script),
            What::File => file(known, fcgi, &script, &mut value),
            What::Rest => value.extend_from_slice(&rest),
            What::Folder => match &fcgi.root {
                Some(root) => _ = folder(known, root, &mut value),
                None => known.value(&Value::Root, &mut value),
            },
        }
        if !value.is_empty() || !param.only_if_there {
            params.add(&param.name, &value);
        }
    }
    let tags = if plan.asks_page { Vec::new() } else { tags::given(known, replaced) };
    let is_whole =
        !plan.asks_page && !Changes::can_ask_again(known, plan.body) && Changes::need_all(known) && Changes::asks_for_bytes(known);
    let is_replaced = |name: &[u8]| {
        is_whole && name.eq_ignore_ascii_case(b"range")
            || replaced.has(name)
            || tags.iter().any(|(tag, _)| tag.as_bytes().eq_ignore_ascii_case(name))
    };
    // A name with an underscore has no variable of its own. If such names pass, they have the one of the same name with hyphens.
    let with_hyphens = |(name, value)| Some((http::with_hyphens(name, replaced)?, value));
    let cleaned = crate::signin::without_own(known.lines());
    let more: Vec<_> = http::lines(&cleaned).filter(|_| known.area.settings.underscores).filter_map(with_hyphens).collect();
    let all: Vec<Field> = http::lines(&cleaned).chain(more.iter().map(|(name, value)| (&name[..], *value))).collect();
    // Which names may be there more than once.
    let (_, twice) = all.iter().map(|(name, _)| http::mark(name)).fold((0, 0), |(once, twice), mark| (once | mark, twice | once & mark));
    let mut has_host = false;
    let cookies = sticky::cookies_for(known, app, replaced);
    cookies.iter().filter(|line| !line.is_empty()).for_each(|line| _ = params.header(b"cookie", line));
    for (n, &(name, value)) in all.iter().enumerate() {
        if cookies.is_some() && name.eq_ignore_ascii_case(b"cookie") {
            continue;
        }
        let is_length = length.is_none() && name.eq_ignore_ascii_case(b"content-length");
        if is_length || hop_by_hop(name) || is_replaced(name) {
            continue;
        }
        has_host |= name.eq_ignore_ascii_case(b"host");
        if twice & http::mark(name) == 0 {
            params.header(name, value);
            continue;
        }
        let mut same = all.iter().enumerate().filter(|(_, (other, _))| other.eq_ignore_ascii_case(name));
        if same.next().is_some_and(|(first, _)| first == n) {
            let between: &[u8] = if name.eq_ignore_ascii_case(b"cookie") { b"; " } else { b", " };
            let whole = same.fold(value.to_vec(), |whole, (_, (_, more))| [&whole, between, more].concat());
            params.header(name, &whole);
        }
    }
    if !has_host && !replaced.has(b"host") {
        value.clear();
        known.value(&Value::Host, &mut value);
        params.header(b"host", &value);
    }
    http::lines(&ready.added).for_each(|(name, value)| _ = params.header(name, value));
    for (name, text) in &ready.added_filled {
        value.clear();
        known.fill(text, &mut value);
        if !value.is_empty() && !(plan.asks_page && crate::known::is_condition(name)) {
            params.header(name.as_bytes(), &value);
        }
    }
    tags.iter().for_each(|(name, list)| _ = params.header(name.as_bytes(), list));
    if let Some(old) = &plan.old {
        let is_known = [(&b"if-none-match"[..], old.etag()), (b"if-modified-since", old.last_modified())];
        is_known.iter().filter_map(|(name, value)| Some((name, (*value)?))).for_each(|(name, value)| _ = params.header(name, value));
    }
    if let Some(section) = &plan.section {
        section.headers().for_each(|(name, value)| _ = params.header(name, &value));
    }
    // A part of it would be another request.
    params.end().map_err(|e| if e == fastcgi::Error::Nul { 400u16 } else { 431 })?;
    match fcgi.dialect {
        _ if !whole => {}
        Dialect::FastCgi => {
            if length.is_some() {
                write_body(plan.number, &plan.held, &mut out);
            }
            out.extend_from_slice(&body_end(plan.number));
        }
        _ => {
            if length.is_some() {
                out.extend_from_slice(&plan.held);
            }
        }
    }
    Ok(out)
}

/// A number for the next request, which differs from those before it. An answer to one of them that comes late on the same connection is
/// then no answer to this one. An application that closes the connection each time always gets the same number.
pub fn number(keeps: bool) -> u16 {
    thread_local!(static LAST: Cell<u16> = const { Cell::new(0) });
    if !keeps {
        return 1;
    }
    let next = LAST.get().checked_add(1).unwrap_or(1);
    LAST.set(next);
    next
}

/// Writes a piece of the body in records of the request with this number.
pub fn write_body(number: u16, piece: &[u8], out: &mut Vec<u8>) {
    for piece in piece.chunks(MAX_RECORD) {
        let Some((head, padding)) = stdin(number, piece.len()) else { continue };
        [&head, piece, padding].iter().for_each(|part| out.extend_from_slice(part));
    }
}

/// Reads what a script answers.
pub struct Records {
    reader: Reader,
    /// There are none: the answer comes as it is, and ends with the connection.
    is_plain: bool,
    /// The page that memcached is asked for.
    page: Option<memcached::Reader>,
    is_done: bool,
    /// The application has had no room for the request.
    is_refused: bool,
    /// Its connection can carry the next request.
    keeps: bool,
    has_head: bool,
    /// So much of the content is still to come, if that is known.
    left: Option<u64>,
    /// What it has written for the log, and whose request it was.
    log: Vec<u8>,
    who: Vec<u8>,
}

impl Records {
    pub fn new(plan: &Plan<'_>, fcgi: &Fcgi) -> Self {
        let page = (fcgi.dialect == Dialect::Memcached).then(|| {
            let kind = crate::route::kind_of(plan.settings(), plan.known.path());
            memcached::Reader::new(plan.key.clone(), kind, fcgi.gzip)
        });
        Self {
            page,
            reader: Reader::new(plan.number),
            is_plain: fcgi.dialect != Dialect::FastCgi,
            is_done: false,
            is_refused: false,
            keeps: fcgi.keeps,
            has_head: false,
            left: None,
            log: Vec::new(),
            who: plan.known.asked(),
        }
    }

    /// Why there is no answer, although the request has ended.
    pub fn why_not(&self) -> Fault {
        match self.is_refused {
            true => Fault::new(503, "it has no room for another request. Let it run more processes at once", Reason::Closed),
            false => Fault::new(502, "the script ended without an answer. The log of the application may say why", Reason::Closed),
        }
    }

    /// Whether nothing is left on the connection, and it stays open.
    pub fn is_free(&self) -> bool {
        self.keeps && self.is_done
    }

    pub fn is_done(&self) -> bool {
        self.is_done
    }

    /// Whether memcached has no such page.
    pub fn is_missing(&self) -> bool {
        self.page.as_ref().is_some_and(memcached::Reader::is_missing)
    }

    /// Leaves in a part only what the script has written for the visitor.
    pub fn unpack(&mut self, part: &mut Part) -> io::Result<()> {
        if let Some(page) = &mut self.page {
            let here = page.next(part).map_err(|_| ErrorKind::InvalidData)?;
            part.shorten(here.end);
            part.skip(here.start);
            self.is_done = page.is_done();
            self.keeps &= page.is_clean();
            return Ok(());
        }
        if self.is_plain {
            self.is_done |= part.is_empty();
            return Ok(());
        }
        if part.bytes_mut().is_none() {
            *part = Bytes::from(part.to_vec()).into();
        }
        let bytes = part.bytes_mut().unwrap_or_default();
        // The first piece stays where it is, and the others move next to it.
        let (mut at, mut start, mut end) = (0, None, 0);
        while !self.is_done {
            match self.reader.next(bytes, &mut at).map_err(|_| ErrorKind::InvalidData)? {
                fastcgi::Part::Content(piece) if start.is_none() => (start, end) = (Some(piece.start), piece.end),
                fastcgi::Part::Content(piece) => {
                    let length = piece.len();
                    bytes.copy_within(piece, end);
                    end += length;
                }
                fastcgi::Part::Log(piece) => {
                    let (piece, room) = (&bytes[piece], LOG.saturating_sub(self.log.len()));
                    self.log.extend_from_slice(&piece[..piece.len().min(room)]);
                }
                fastcgi::Part::End(said) => {
                    (self.is_done, self.is_refused) = (true, said.refused.is_some());
                    // More than the answer is there, so nobody knows what the next one would be.
                    self.keeps &= at == bytes.len();
                }
                fastcgi::Part::More => break,
            }
        }
        part.shorten(end);
        part.skip(start.unwrap_or(end));
        Ok(())
    }

    /// Writes the head of the answer as HTTP has it. Returns whether all of it is here.
    pub fn write_head(&mut self, part: &mut Part, is_head: bool) -> io::Result<bool> {
        if self.has_head {
            return Ok(true);
        }
        if let Some(page) = &self.page {
            let Some((text, length)) = page.head() else { return Ok(false) };
            self.left = Some(if is_head { 0 } else { length });
            part.prepend(&text);
            self.has_head = true;
            return Ok(true);
        }
        let Some(head) = fastcgi::head(part, ANSWER_HEAD).map_err(|_| ErrorKind::InvalidData)? else { return Ok(false) };
        let mut text = Bytes::new();
        let _ = write!(text, "HTTP/1.1 {} ", head.status);
        text.extend_from_slice(head.reason.unwrap_or(http::reason(head.status).as_bytes()));
        text.extend_from_slice(b"\r\n");
        for (name, value) in head.lines() {
            if name.eq_ignore_ascii_case(b"content-length") {
                self.left = http::number(value);
            }
            write_field(name, value, &mut text);
        }
        let (length, has_body) = (head.length, !is_head && !matches!(head.status, 204 | 304));
        if self.is_done && self.left.is_none() && has_body {
            // All of it is here, so the visitor learns how long it is.
            let _ = write!(text, "content-length: {}\r\n", part.len() - length);
        }
        text.extend_from_slice(b"\r\n");
        if !has_body {
            self.left = Some(0);
        }
        part.skip(length);
        part.prepend(&text);
        self.has_head = true;
        Ok(true)
    }

    /// Leaves in a part only what belongs to the body. Returns whether the body is complete.
    pub fn cut(&mut self, part: &mut Part) -> io::Result<bool> {
        let Some(left) = &mut self.left else { return Ok(self.is_done) };
        part.shorten((*left).min(part.len() as u64) as usize);
        *left -= part.len() as u64;
        if self.is_done && *left > 0 { Err(ErrorKind::UnexpectedEof.into()) } else { Ok(*left == 0) }
    }
}

impl Drop for Records {
    fn drop(&mut self) {
        for line in self.log.split(|&c| c == b'\n').map(fastcgi::log_line).filter(|line| !line.is_empty()) {
            say::write(Level::Error, &format!("php: {}: {line}", fastcgi::log_line(&self.who)), &[("request", &self.who)]);
        }
    }
}
