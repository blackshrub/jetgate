//! What happens to a request, whichever protocol brought it.
use crate::{
    application::Application,
    buffers::Kind,
    files::{self, Answer, Files},
    http::{self, Body, Chunks, Head},
    http1,
    part::{Part, Text},
    runtime::here,
    server::Shared,
    socket::{Either, Socket, first_of, pump_both},
};
use firewall::engine::{self, Firewall, Inspection, Verdict};
use std::{
    cell::RefCell,
    io::{self, ErrorKind, Write},
    mem,
    net::SocketAddr,
    pin::pin,
    time::Duration,
};

/// The head of an answer may be this long.
const ANSWER_HEAD: usize = 64 * 1024;
/// A longer body stays in the kernel, unless no more than half as much of it is missing.
const LARGE: u64 = 20 * 1024;
/// How long an application may take for an answer, and for each step of it.
const ANSWER_TIME: Duration = Duration::from_secs(60);
/// How long a connection that no longer speaks HTTP may be silent.
const SILENCE: Duration = Duration::from_secs(300);

/// Who answers the requests that pass.
pub enum Origin {
    Application(Application),
    Files(&'static Files),
}

/// What a worker needs for every request.
pub struct Setup {
    pub origin: Origin,
    firewall: Option<&'static Firewall>,
    watch: RefCell<engine::Worker>,
    #[expect(clippy::vec_box, reason = "each of them moves twice for every request")]
    inspections: RefCell<Vec<Box<Inspection>>>,
    /// The second that the date was written for, and the date.
    date: RefCell<(u64, String)>,
}

impl Setup {
    pub fn new(shared: &'static Shared, origin: Origin) -> Self {
        let firewall = shared.firewall.as_ref();
        let watch = RefCell::new(firewall.map_or_else(engine::Worker::default, Firewall::worker));
        Self { origin, firewall, watch, inspections: RefCell::default(), date: RefCell::default() }
    }
}

enum Next {
    Forward,
    Serve(&'static Answer),
    Refuse(u16, Option<Vec<u8>>),
    Drop,
}

/// What is to be done with a request. Nothing in it points to the request.
pub struct Plan {
    next: Next,
    /// The request as the application gets it, up to the lines about its body.
    text: Text,
    body: Body,
    in_chunks: bool,
    is_head: bool,
    is_safe: bool,
    /// What the client wants to speak instead of HTTP.
    upgrade: Option<Vec<u8>>,
    inspection: Option<Box<Inspection>>,
}

impl Plan {
    pub fn refuse(status: u16) -> Self {
        let next = Next::Refuse(status, None);
        Self {
            next,
            text: Text::new(),
            body: Body::NONE,
            in_chunks: false,
            is_head: false,
            is_safe: false,
            upgrade: None,
            inspection: None,
        }
    }
}

fn follow(verdict: Verdict) -> Option<Next> {
    match verdict {
        Verdict::Pass => None,
        Verdict::Deny(status) => Some(Next::Refuse(status, None)),
        Verdict::Redirect(status, to) => Some(Next::Refuse(status, Some(to.to_vec()))),
        Verdict::Drop => Some(Next::Drop),
    }
}

/// Reads and judges a request head.
pub fn prepare(setup: &Setup, r: &http::Request, client: SocketAddr, server: SocketAddr) -> Plan {
    let mut plan = Plan {
        next: Next::Forward,
        text: Text::new(),
        body: r.body,
        in_chunks: r.body == Body::Chunked,
        is_head: r.method == b"HEAD",
        is_safe: r.is_safe(),
        upgrade: r.upgrade.map(<[u8]>::to_vec),
        inspection: None,
    };
    if let Some(f) = setup.firewall {
        let (watch, mut t) = (&mut setup.watch.borrow_mut(), setup.inspections.borrow_mut().pop().unwrap_or_default());
        let request = engine::Request { method: r.method, target: r.target, protocol: r.version, headers: r.headers, client, server };
        let mut verdict = f.request_head(watch, &mut t, &request);
        if verdict == Verdict::Pass && r.body == Body::NONE {
            verdict = f.request_body(watch, &mut t, b"");
        }
        plan.inspection = Some(t);
        if let Some(next) = follow(verdict) {
            plan.next = next;
            return plan;
        }
    }
    match &setup.origin {
        Origin::Files(files) => plan.next = Next::Serve(files.answer(r)),
        Origin::Application(_) => r.write(&mut plan.text),
    }
    plan
}

/// Whoever asked, in any protocol.
pub enum Client<'a> {
    One(&'a mut http1::Client),
}

impl Client<'_> {
    async fn body(&mut self) -> io::Result<Part> {
        match self {
            Self::One(client) => client.body().await,
        }
    }

    async fn answer(&mut self, head: Text, body: Body, first: Part, last: bool) -> io::Result<()> {
        match self {
            Self::One(client) => client.answer(head, body, first, last).await,
        }
    }

    async fn send(&mut self, part: Part, last: bool) -> io::Result<()> {
        match self {
            Self::One(client) => client.send(part, last).await,
        }
    }

    async fn finish(&mut self) -> io::Result<()> {
        match self {
            Self::One(client) => client.finish().await,
        }
    }
}

/// Answers a request. After an error the connection, or what belongs to this request in it, has to end.
pub async fn run(setup: &Setup, client: &mut Client<'_>, mut plan: Plan, address: SocketAddr) -> io::Result<()> {
    let mut held = Part::EMPTY;
    let mut result = Ok(());
    if plan.body != Body::NONE && matches!(plan.next, Next::Forward | Next::Serve(_)) {
        // Few requests have a body, and the others should not carry the memory for it.
        result = Box::pin(inspect_body(setup, client, &mut plan, &mut held)).await;
    }
    if result.is_ok() {
        result = match mem::replace(&mut plan.next, Next::Drop) {
            Next::Forward => forward(setup, client, &mut plan, held).await,
            next => follow_plan(setup, client, &plan, next).await,
        };
    }
    if let (Some(f), Some(mut t)) = (setup.firewall, plan.inspection.take()) {
        if result.is_ok()
            && let Client::One(client) = client
        {
            // The answer leaves before anything else is done.
            result = client.socket.flush().await;
        }
        conclude(setup, f, &mut t, address);
        setup.inspections.borrow_mut().push(t);
    }
    result?;
    client.finish().await
}

/// Answers without an application.
async fn follow_plan(setup: &Setup, client: &mut Client<'_>, plan: &Plan, next: Next) -> io::Result<()> {
    let answer = match next {
        Next::Serve(answer) => answer,
        Next::Refuse(status, to) => {
            let page = if let Origin::Files(files) = &setup.origin { files.page_for(status) } else { None };
            let Some(page) = page else {
                let mut head = Text::new();
                http::write_refusal(status, to.as_deref(), &mut head);
                return client.answer(head, Body::NONE, Part::EMPTY, true).await;
            };
            page
        }
        _ => return Err(ErrorKind::ConnectionAborted.into()),
    };
    let mut head = Text::new();
    head.extend_from_slice(&answer.head);
    let now = here().second();
    {
        let mut date = setup.date.borrow_mut();
        if now != date.0 {
            *date = (now, files::date(now));
        }
        http::write_field(b"date", date.1.as_bytes(), &mut head);
    }
    let body = if plan.is_head { Part::EMPTY } else { Part::fixed(&answer.body) };
    client.answer(head, Body::Length(body.len() as u64), body, true).await
}

/// Lets the firewall judge the request as a whole, and writes down what it found.
fn conclude(setup: &Setup, f: &Firewall, t: &mut Inspection, address: SocketAddr) {
    f.finish(&mut setup.watch.borrow_mut(), t);
    let mut log = Vec::new();
    for e in t.events() {
        log.extend_from_slice(format!("firewall: client {}:", address.ip()).as_bytes());
        t.write_event(&f.program, e, &mut log);
        log.push(b'\n');
    }
    if let Some(reason) = t.refused() {
        log.extend_from_slice(format!("firewall: client {}: {reason}\n", address.ip()).as_bytes());
    }
    if !log.is_empty() {
        // A log that cannot be written must not stop the server.
        let _ = io::stderr().write_all(&log);
    }
}

/// Holds a request until its body is here and judged, as far as the rules want to see it.
async fn inspect_body(setup: &Setup, client: &mut Client<'_>, plan: &mut Plan, held: &mut Part) -> io::Result<()> {
    let (Some(f), Some(t)) = (setup.firewall, &mut plan.inspection) else { return Ok(()) };
    if t.wants_request_body() {
        let limit = f.program.settings.request_limit;
        let mut whole = Vec::new();
        while limit == 0 || whole.len() <= limit {
            here().limit(http1::STEP_TIME);
            let part = match client.body().await {
                Ok(part) => part,
                Err(e) => {
                    let status = match e.kind() {
                        ErrorKind::TimedOut => 408,
                        ErrorKind::InvalidData => 400,
                        _ => return Err(e),
                    };
                    plan.next = Next::Refuse(status, None);
                    return Ok(());
                }
            };
            if part.is_empty() {
                plan.body = Body::Length(whole.len() as u64);
                break;
            }
            whole.extend_from_slice(&part);
        }
        *held = Text::from(whole).into();
    }
    let verdict = f.request_body(&mut setup.watch.borrow_mut(), t, held);
    if let Some(next) = follow(verdict) {
        plan.next = next;
    }
    Ok(())
}

/// What the head of an answer says, once it is read and judged.
enum Read {
    Partial,
    /// An answer before the answer.
    Interim(usize),
    Stop(Next),
    Answer {
        head: Text,
        used: usize,
        body: Body,
        reusable: bool,
        upgrades: bool,
    },
}

fn read_answer(setup: &Setup, plan: &mut Plan, bytes: &[u8]) -> Read {
    let mut fields = http::Fields::new();
    let r = match http::response(bytes, plan.is_head, &mut fields) {
        Head::Ok(r) => r,
        Head::Partial if bytes.len() < ANSWER_HEAD => return Read::Partial,
        _ => return Read::Stop(Next::Refuse(502, None)),
    };
    let upgrades = r.status == 101;
    if r.status < 200 && !upgrades {
        return Read::Interim(r.head_len);
    }
    if upgrades && (plan.upgrade.is_none() || r.upgrade.is_none()) {
        return Read::Stop(Next::Refuse(502, None));
    }
    if let (Some(f), Some(t)) = (setup.firewall, &mut plan.inspection) {
        let watch = &mut setup.watch.borrow_mut();
        let mut verdict = f.response_head(watch, t, b"HTTP/1.1", r.status, r.headers);
        if verdict == Verdict::Pass && (!t.wants_response_body() || r.body == Body::NONE) {
            verdict = f.response_body(watch, t, None);
        }
        if let Some(next) = follow(verdict) {
            return Read::Stop(next);
        }
    }
    let mut head = Text::new();
    r.write(&mut head);
    if let Some(protocol) = r.upgrade.filter(|_| upgrades) {
        head.extend_from_slice(b"connection: upgrade\r\n");
        http::write_field(b"upgrade", protocol, &mut head);
    }
    Read::Answer { head, used: r.head_len, body: r.body, reusable: r.reusable, upgrades }
}

/// Finds the end of an answer's body.
enum Rest {
    Left(u64),
    Chunks(Chunks),
    UntilClose,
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
        };
        let is_over = match self {
            Self::Left(left) => *left == 0,
            Self::Chunks(chunks) => chunks.is_done(),
            Self::UntilClose => false,
        };
        if !is_over && came == 0 && !with_head {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        Ok((is_over, used < came))
    }
}

/// Has a request answered by the application.
async fn forward(setup: &Setup, client: &mut Client<'_>, plan: &mut Plan, held: Part) -> io::Result<()> {
    let Origin::Application(application) = &setup.origin else { return Err(ErrorKind::NotFound.into()) };
    let mut request = mem::replace(&mut plan.text, Text::from(Vec::new()));
    if let Some(protocol) = &plan.upgrade {
        request.extend_from_slice(b"connection: upgrade\r\n");
        http::write_field(b"upgrade", protocol, &mut request);
    }
    // What is here as a whole goes at once, and can go again.
    let whole = plan.body == Body::Length(held.len() as u64);
    if plan.in_chunks {
        if whole {
            http::write_field(b"content-length", held.len().to_string().as_bytes(), &mut request);
        } else {
            request.extend_from_slice(b"transfer-encoding: chunked\r\n");
        }
    }
    request.extend_from_slice(b"\r\n");
    if whole {
        request.extend_from_slice(&held);
    }
    let mut request = Part::from(request);
    let mut only_fresh = false;
    let (link, mut part) = loop {
        let used = if only_fresh { None } else { application.used() };
        let is_fresh = used.is_none();
        let link = match used {
            Some(link) => link,
            None => match application.connect().await {
                Ok(link) => link,
                Err(e) => return follow_plan(setup, client, plan, refusal(&e)).await,
            },
        };
        here().limit(ANSWER_TIME);
        link.start_to_send(request, false);
        let came = if whole { link.receive().await } else { Box::pin(send_body(client, &link, &held, plan.body)).await? };
        let is_late = matches!(&came, Err(e) if e.kind() == ErrorKind::TimedOut);
        match came {
            Ok(part) if !part.is_empty() => break (link, part),
            // It may have closed the connection before it saw the request.
            _ if !is_fresh && plan.is_safe && whole && !is_late => {
                only_fresh = true;
                request = link.take_back().await;
            }
            Ok(_) => return follow_plan(setup, client, plan, Next::Refuse(502, None)).await,
            Err(e) => return follow_plan(setup, client, plan, refusal(&e)).await,
        }
    };
    let (head, body, mut reusable, upgrades) = loop {
        match read_answer(setup, plan, &part) {
            Read::Answer { head, used, body, reusable, upgrades } => {
                part.skip(used);
                break (head, body, reusable, upgrades);
            }
            Read::Stop(next) => return follow_plan(setup, client, plan, next).await,
            Read::Interim(used) => part.skip(used),
            Read::Partial => {}
        }
        match link.receive().await {
            Ok(more) if more.is_empty() => return follow_plan(setup, client, plan, Next::Refuse(502, None)).await,
            Ok(more) if part.is_empty() => part = more,
            Ok(more) => part.append(&more),
            Err(e) => return follow_plan(setup, client, plan, refusal(&e)).await,
        }
    };
    if upgrades {
        return Box::pin(tunnel(client, head, part, &link)).await;
    }
    // An answer that came before the whole request did ends the connection it came on.
    reusable &= whole && !link.is_sending();
    let mut rest = match body {
        Body::Length(length) => Rest::Left(length),
        Body::Chunked => Rest::Chunks(Chunks::default()),
        Body::UntilClose => Rest::UntilClose,
    };
    // The start of a large answer is short, so that the rest does not have to be copied.
    let length = if let Body::Length(length) = body { Some(length + 512).filter(|&whole| whole <= LARGE) } else { Some(0) };
    let (mut last, more) = rest.take(&mut part, true)?;
    reusable &= !more;
    if last {
        give_back(application, link, reusable, length);
        return client.answer(head, body, part, true).await;
    }
    let Client::One(one) = client;
    if let Rest::Left(left) = rest
        && left > LARGE / 2
        && one.takes_a_pipe()
    {
        one.pump(head, part, &link, left).await?;
        reusable &= link.is_empty();
        give_back(application, link, reusable, length);
        return Ok(());
    }
    link.kind.set(Kind::Long);
    client.answer(head, body, part, false).await?;
    while !last {
        here().limit(ANSWER_TIME);
        let mut part = link.receive().await?;
        let (is_last, more) = rest.take(&mut part, false)?;
        (last, reusable) = (is_last, reusable && !more);
        if last || !part.is_empty() {
            client.send(part, last).await?;
        }
    }
    give_back(application, link, reusable, length);
    Ok(())
}

/// Keeps a connection for the next request. The next answer will probably be as long as this one.
fn give_back(application: &Application, link: Socket, reusable: bool, length: Option<u64>) {
    if reusable {
        link.kind.set(length.map_or(Kind::Short, |length| Kind::fitting(Some(length))));
        application.keep(link);
    }
}

fn refusal(error: &io::Error) -> Next {
    Next::Refuse(if error.kind() == ErrorKind::TimedOut { 504 } else { 502 }, None)
}

/// Passes on a body while it comes in. Returns the start of the answer, which may come before the body has ended.
async fn send_body(client: &mut Client<'_>, link: &Socket, held: &Part, body: Body) -> io::Result<io::Result<Part>> {
    let in_chunks = body == Body::Chunked;
    let frame = |part: &[u8]| {
        let mut text = Text::new();
        if in_chunks {
            text.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
        }
        text.extend_from_slice(part);
        if in_chunks {
            text.extend_from_slice(b"\r\n");
        }
        Part::from(text)
    };
    if !held.is_empty() && link.send(frame(held), false).await.is_err() {
        return Ok(link.receive().await);
    }
    loop {
        here().limit(ANSWER_TIME);
        let part = match first_of(pin!(link.receive()), pin!(client.body())).await {
            Either::First(answer) => return Ok(answer),
            Either::Second(part) => part?,
        };
        let is_over = part.is_empty();
        let part = match (is_over, in_chunks) {
            (true, true) => Part::fixed(b"0\r\n\r\n"),
            (false, true) => frame(&part),
            _ => part,
        };
        // An application that has closed the connection may have said why.
        if is_over && part.is_empty() || link.send(part, false).await.is_err() || is_over {
            return Ok(link.receive().await);
        }
    }
}

/// Passes on everything in both directions until one side ends the connection.
async fn tunnel(client: &mut Client<'_>, head: Text, first: Part, link: &Socket) -> io::Result<()> {
    let Client::One(client) = client;
    let held = client.start_tunnel(head, first).await?;
    link.send(held, false).await?;
    pump_both(&client.socket, link, SILENCE).await
}
