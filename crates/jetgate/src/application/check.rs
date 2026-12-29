//! Asks applications again and again whether they are well, as the line "check" of their group says it.
use super::{Connected, Contact, Group, Member};
use crate::{
    clock,
    exchange::fault::{Fault, said},
    faults,
    http::{self, Head},
    part::{Part, Text},
    runtime::{here, sleep},
    say::{self, Level},
    server,
    setup::Setup,
};
use config::model::Check;
use protocols::{
    Fields,
    http2::{Answers, Client, Code, Limits},
};
use std::{
    io::{self, ErrorKind, Write},
    mem,
    rc::{Rc, Weak},
    time::Duration,
};

/// More than this is not read of an answer.
const MOST: usize = 64 << 10;

/// Looks after all applications that are to be checked. One worker does it for all, and each worker has its share of them.
pub fn start(setup: &Rc<Setup>, worker: usize, workers: usize) {
    let checked = setup.config().groups.iter().zip(&setup.groups).filter_map(|(about, group)| Some((about, about.check.as_ref()?, group)));
    let members = checked.flat_map(|(about, check, group)| {
        let wanted = group.members.iter().filter(|member| !member.is_down);
        wanted.map(move |member| (about, check, group, member))
    });
    for (about, check, group, member) in members.skip(worker).step_by(workers) {
        let contact = setup.checked_with(about, group);
        let (setup, group, member) = (Rc::downgrade(setup), group.clone(), member.clone());
        let (name, check) = (about.name.clone(), check.clone());
        let begin = move || look_after(setup.clone(), group.clone(), member.clone(), name.clone(), check.clone(), contact.clone());
        here().spawn(faults::ever(begin));
    }
}

/// Looks after one of them until another configuration holds.
async fn look_after(setup: Weak<Setup>, group: Rc<Group>, member: Rc<Member>, name: String, check: Check, contact: Contact) {
    let is_current = || server::current().is_some_and(|current| Weak::as_ptr(&setup) == Rc::as_ptr(&current));
    let health = &member.health;
    // As long as something is unsure, it is asked more often.
    let step = (check.every / 4).max(Duration::from_millis(25));
    let (mut due, mut passed, mut failed) = (0, 0, 0);
    while is_current() {
        let (was_out, now) = (health.is_out(), clock::now());
        let is_unsure = !health.is_paused() && (was_out || failed > 0);
        // Once another server is there, that one asks.
        if is_unsure || now >= due && !server::is_leaving() {
            due = now + check.every.saturating_sub(step / 2).as_millis() as u64;
            let result = ask(&member, &check, &contact).await;
            if !is_current() {
                return;
            }
            let is_new = health.is_new();
            match result {
                Ok(()) if was_out && passed + 1 < check.passes => passed += 1,
                Ok(()) => {
                    (passed, failed) = (0, 0);
                    if was_out {
                        let time = health.take_back();
                        say(&member, Level::Info, || format!("{} in the group {name} is back after {time}s", member.name));
                    }
                }
                Err(why) => {
                    (passed, failed) = (0, failed + 1);
                    // Of one that nobody knows yet, nothing speaks for it.
                    if (was_out || is_new || failed >= check.fails) && health.leave_out(&why) {
                        let is_alone =
                            group.members.iter().all(|member| member.is_down || member.health.is_paused() || member.health.is_out());
                        let more = if is_alone { ". Nobody else in the group is well, so it is still asked" } else { "" };
                        say(&member, Level::Error, || {
                            format!("{} in the group {name} gets no requests until its checks pass: {why}{more}", member.name)
                        });
                    }
                }
            }
        }
        sleep(step).await;
    }
}

/// Writes into the log how one of them is, unless somebody is working on it.
fn say(member: &Member, level: Level, what: impl FnOnce() -> String) {
    if !member.health.is_paused() {
        say::write(level, &what(), &[("application", member.name.as_bytes())]);
    }
}

/// Asks once, and says what is wrong.
async fn ask(member: &Rc<Member>, check: &Check, contact: &Contact) -> Result<(), String> {
    let result = answer(member, check, contact).await;
    here().unlimited();
    result
}

async fn answer(member: &Rc<Member>, check: &Check, contact: &Contact) -> Result<(), String> {
    if let Some(service) = &check.grpc {
        return serves(member, check, service, contact).await;
    }
    if check.path.is_none() && contact.is_translated {
        // Requests share connections there, and one that is open says nothing about the next.
        return member.open(check.within, contact).await.map(drop).map_err(|e| Fault::away(&e, check.within).why().to_owned());
    }
    // The time counts until the end of the answer.
    let link = member.connect(check.within, contact).await.map_err(|e| Fault::away(&e, check.within).why().to_owned())?;
    let Some(path) = &check.path else { return Ok(()) };
    let host = host_for(member, check);
    let mut request = Text::new();
    let _ = write!(request, "GET {path} HTTP/1.1\r\nhost: {host}\r\nuser-agent: jetgate-check\r\naccept: */*\r\nconnection: close\r\n\r\n");
    let closed = || format!("it closed the connection without an answer to GET {path}");
    let silent = |e: io::Error| match e.kind() {
        ErrorKind::TimedOut => format!("GET {path} was not answered within {}", said(check.within)),
        _ => closed(),
    };
    link.send(Part::from(request), false).await.map_err(silent)?;
    let mut came = Vec::new();
    let status = loop {
        match http::response(&came, false, &mut http::Fields::new()) {
            Head::Ok(answer) if answer.status >= 200 || answer.status == 101 => break answer.status,
            // An answer before the answer, such as 103.
            Head::Ok(answer) => {
                let used = answer.head_len;
                came.drain(..used);
                continue;
            }
            Head::Partial if came.len() < MOST => {}
            _ => return Err(format!("what it answers to GET {path} is not HTTP")),
        }
        let part = link.receive().await.map_err(silent)?;
        if part.is_empty() {
            return Err(closed());
        }
        came.extend_from_slice(&part);
    };
    here().spawn(finish(link));
    let is_good = if check.statuses.is_empty() {
        (200..400).contains(&status)
    } else {
        check.statuses.iter().any(|&(first, last)| (first..=last).contains(&status))
    };
    is_good.then_some(()).ok_or_else(|| format!("GET {path} was answered with {status}"))
}

fn host_for<'a>(member: &'a Member, check: &'a Check) -> &'a str {
    check.host.as_deref().unwrap_or(if member.name.starts_with("unix:") { "localhost" } else { &member.name })
}

/// What an application says about its health in gRPC.
#[derive(Default)]
struct Health {
    http: u16,
    status: Option<u16>,
    message: Vec<u8>,
    is_over: bool,
}

impl Health {
    fn read(&mut self, fields: &Fields) {
        let status = fields.get(b"grpc-status").and_then(|text| str::from_utf8(text).ok()?.trim().parse().ok());
        self.status = status.or(self.status);
    }
}

impl Answers for Health {
    fn informational(&mut self, _: u32, _: u16, _: Fields) {}

    fn head(&mut self, _: u32, status: u16, fields: Fields, end: bool) {
        (self.http, self.is_over) = (status, end);
        self.read(&fields);
    }

    fn data(&mut self, _: u32, bytes: &[u8], end: bool) {
        self.message.extend_from_slice(&bytes[..bytes.len().min(MOST - self.message.len())]);
        self.is_over = end;
    }

    fn trailers(&mut self, _: u32, fields: Fields) {
        self.read(&fields);
        self.is_over = true;
    }

    fn reset(&mut self, _: u32, _: Code) {
        self.is_over = true;
    }

    fn refused(&mut self, _: u32) {
        self.is_over = true;
    }

    fn writable(&mut self, _: u32) {}
}

/// Asks an application how it is, as the service `grpc.health.v1.Health` of the gRPC project wants to be asked: a message with the name of
/// a service goes there, and a number comes back.
async fn serves(member: &Member, check: &Check, service: &str, contact: &Contact) -> Result<(), String> {
    const QUESTION: &str = "the question about its health";
    let (link, mut came) = member.open(check.within, contact).await.map_err(|e| Fault::away(&e, check.within).why().to_owned())?;
    let silent = |e: io::Error| match e.kind() {
        ErrorKind::TimedOut => format!("{QUESTION} was not answered within {}", said(check.within)),
        _ => format!("it closed the connection without an answer to {QUESTION}"),
    };
    let window = MOST as u32;
    let limits = Limits { streams: 1, stream_window: window, connection_window: window, fields: window, extended_connect: false };
    let (mut client, mut health) = (Client::new(limits), Health::default());
    let scheme: &[u8] = if contact.secured.is_some() { b"https" } else { b"http" };
    let fields: [(&[u8], &[u8]); 7] = [
        (b":method", b"POST"),
        (b":scheme", scheme),
        (b":authority", host_for(member, check).as_bytes()),
        (b":path", b"/grpc.health.v1.Health/Check"),
        (b"content-type", b"application/grpc"),
        (b"te", b"trailers"),
        (b"user-agent", b"jetgate-check"),
    ];
    let stream = client.request(fields, false).unwrap_or_default();
    client.send(stream, &question(service), true);
    loop {
        if !came.is_empty() {
            client.receive(&came, &mut health).map_err(|e| format!("it does not speak HTTP/2 there: {}", e.reason))?;
        }
        if health.is_over {
            break;
        }
        let output = mem::take(client.output());
        if !output.is_empty() {
            link.send(Text::from(output).into(), false).await.map_err(silent)?;
        }
        came = link.receive().await.map_err(silent)?;
        if came.is_empty() {
            return Err(silent(ErrorKind::UnexpectedEof.into()));
        }
    }
    here().spawn(finish(link));
    let whose = if service.is_empty() { String::new() } else { format!(" about \"{service}\"") };
    match health.status {
        Some(0) => match (health.message.get(5..), service) {
            (Some([0x08, 1, ..]), _) => Ok(()),
            // Zero is not written: it does not know yet.
            (Some([]) | Some([0x08, ..]), _) => Err(format!("it says{whose} that it is not ready")),
            _ => Err(format!("what it answers to {QUESTION} cannot be read")),
        },
        Some(status) if check.statuses.iter().any(|&(first, last)| (first..=last).contains(&status)) => Ok(()),
        Some(5) if !service.is_empty() => Err(format!("it does not know a service \"{service}\"")),
        Some(12) => Err("it does not have the service grpc.health.v1.Health. If that is enough, write: check grpc status 12".to_owned()),
        Some(status) => Err(format!("{QUESTION} was answered with the status {status} of gRPC")),
        None if health.http > 0 && health.http != 200 => Err(format!("{QUESTION} was answered with {}", health.http)),
        None => Err(format!("it gave up {QUESTION}")),
    }
}

/// The message with this name: its length, and the field 1 if the name is not empty.
fn question(service: &str) -> Vec<u8> {
    let name = &service.as_bytes()[..service.len().min(127)];
    let field = if name.is_empty() { Vec::new() } else { [&[0x0a, name.len() as u8], name].concat() };
    [&[0, 0, 0, 0, field.len() as u8], &*field].concat()
}

/// Takes the rest of an answer, so that the application does not see a broken connection each time.
async fn finish(link: Box<Connected>) {
    here().limit(Duration::from_secs(1));
    let mut left = MOST;
    while let Ok(part) = link.receive().await {
        if part.is_empty() || part.len() > left {
            return;
        }
        left -= part.len();
    }
}
