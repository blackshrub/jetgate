//! Connections that go on to an application, whatever is spoken in them. The name in their TLS greeting says to which one. With `tcp://`
//! they go on as they came, with `tls://` jetgate takes the encryption off.
use crate::{
    application::{Busy, Connected, Contact, Group, Refused, Tried},
    clock,
    exchange::fault::Fault,
    known::Visitor,
    net,
    numbers::{Ended, Reason, Sending},
    part::{Part, Text},
    route::says,
    runtime::{here, sleep},
    say,
    secure::Port,
    server::{Counted, encrypt, meet},
    setup::Setup,
    socket::{Either, Socket, first_of},
    told::{self, Told},
};
use config::{model::Stream, value::Piece};
use std::{
    cell::Cell,
    io::{self, ErrorKind},
    net::IpAddr,
    os::fd::AsRawFd,
    pin::pin,
    rc::Rc,
    sync::{Arc, atomic::AtomicU64},
    time::{Duration, Instant},
};

/// A greeting may be so long, and take so long to come.
const MOST: usize = 16 * 1024;
const GREETING: Duration = Duration::from_secs(5);
/// It comes in one piece, or in a few. With each, all of it is read again, so whoever sends more of them is not waited for.
const PIECES: usize = 64;
/// The rest of the handshake may take so long, if it is jetgate that answers.
const HANDSHAKE: Duration = Duration::from_secs(10);

/// The protocol of those who look for the proof that a name belongs to this server.
const PROOF: &[u8] = b"acme-tls/1";
/// How long to wait for the last bytes to arrive when the other side broke off.
const DRAIN: Duration = Duration::from_secs(30);
/// The longest record of TLS, with what its encryption may add.
const RECORD: usize = (16 + 2) * 1024;

/// What a connection begins with.
#[derive(Debug, PartialEq, Eq)]
enum Greeting {
    /// More has to come first.
    Partial,
    /// The name that is asked for, in small letters.
    Name(String),
    /// No name is asked for, or this is not TLS.
    Nameless,
}

/// Why a greeting cannot be read any further.
enum Stop {
    /// The rest has not come yet.
    Cut,
    Wrong,
}

/// Goes through the bytes of a handshake, wherever its records cut it.
struct Walk<'a> {
    bytes: &'a [u8],
    /// So much of the current record is left.
    left: usize,
}

impl Walk<'_> {
    /// Sees to it that the next byte belongs to the handshake.
    fn open(&mut self) -> Result<(), Stop> {
        if self.left == 0 {
            // What is not TLS shows with its first bytes, and nobody waits for more of it.
            if self.bytes.first().is_some_and(|&kind| kind != 22) || self.bytes.get(1).is_some_and(|&version| version != 3) {
                return Err(Stop::Wrong);
            }
            let [_, _, _, high, low, rest @ ..] = self.bytes else { return Err(Stop::Cut) };
            self.left = usize::from(*high) << 8 | usize::from(*low);
            self.bytes = rest;
            if self.left == 0 || self.left > RECORD {
                return Err(Stop::Wrong);
            }
        }
        if self.bytes.is_empty() { Err(Stop::Cut) } else { Ok(()) }
    }

    /// Passes over bytes, and shows them piece by piece.
    fn pass(&mut self, mut count: usize, mut each: impl FnMut(&[u8])) -> Result<(), Stop> {
        while count > 0 {
            self.open()?;
            let now = count.min(self.left).min(self.bytes.len());
            each(&self.bytes[..now]);
            (self.bytes, self.left, count) = (&self.bytes[now..], self.left - now, count - now);
        }
        Ok(())
    }

    fn number(&mut self, size: usize) -> Result<usize, Stop> {
        let mut number = 0;
        self.pass(size, |bytes| number = bytes.iter().fold(number, |number, &c| number << 8 | usize::from(c)))?;
        Ok(number)
    }
}

/// Reads the name in a TLS greeting. What comes behind the name does not have to be here.
fn read(bytes: &[u8]) -> Greeting {
    match name(&mut Walk { bytes, left: 0 }) {
        Ok(Some(name)) => Greeting::Name(name),
        Ok(None) | Err(Stop::Wrong) => Greeting::Nameless,
        Err(Stop::Cut) => Greeting::Partial,
    }
}

fn name(walk: &mut Walk) -> Result<Option<String>, Stop> {
    if walk.number(1)? != 1 {
        return Err(Stop::Wrong);
    }
    let whole = walk.number(3)?;
    // The version and 32 random bytes, then the session, the ciphers and the ways to compress, each behind its length.
    walk.pass(34, |_| ())?;
    let mut used = 34;
    for size in [1, 2, 1] {
        let length = walk.number(size)?;
        walk.pass(length, |_| ())?;
        used += size + length;
    }
    if used >= whole {
        return Ok(None);
    }
    let mut left = walk.number(2)?;
    while left >= 4 {
        let (kind, length) = (walk.number(2)?, walk.number(2)?);
        left = left.checked_sub(4 + length).ok_or(Stop::Wrong)?;
        if kind != 0 {
            walk.pass(length, |_| ())?;
            continue;
        }
        // A list, in which there has only ever been one name.
        walk.number(2)?;
        let (kind, size) = (walk.number(1)?, walk.number(2)?);
        if kind != 0 || size == 0 || size > 255 || size + 5 > length {
            return Ok(None);
        }
        let mut name = Vec::new();
        walk.pass(size, |bytes| name.extend_from_slice(bytes))?;
        // It is written into logs, so nothing else may stand in it.
        let is_name = name.iter().all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'));
        return Ok(is_name.then(|| String::from_utf8_lossy(&name).to_ascii_lowercase()));
    }
    Ok(None)
}

/// Where somebody has come in, if some of those who come in there are sent on.
pub struct Way {
    pub setup: Rc<Setup>,
    pub listener: usize,
}

/// Whether our own time was up. The kernel gives its errors a number, also when the other side does not answer any more.
fn is_late(error: &io::Error) -> bool {
    error.kind() == ErrorKind::TimedOut && error.raw_os_error().is_none()
}

/// Finds out for whom a connection is. The websites get what has come of it as it is, and read nothing twice.
pub async fn sort(socket: Socket, visitor: Visitor, port: Option<Arc<Port>>, way: Way, mut came: Part, counted: Counted) {
    let listener = &way.setup.config().listeners[way.listener];
    let mut name = None;
    // Some wait until the server has spoken, but nobody does so who wants TLS from jetgate.
    let may_wait = listener.streams.other.is_some_and(|number| way.setup.config().streams[number].tls.is_none());
    if listener.streams.has_names() || !may_wait {
        here().limit(GREETING);
        for piece in 0.. {
            match read(&came) {
                Greeting::Name(found) => name = Some(found),
                Greeting::Partial if came.len() < MOST && piece < PIECES => {
                    match socket.receive().await {
                        // Some look whether there is somebody, and leave again.
                        Ok(part) if part.is_empty() && came.is_empty() => return,
                        Ok(part) if part.is_empty() => break,
                        Ok(part) if came.is_empty() => came = part,
                        Ok(part) => came.append(&part),
                        Err(e) if is_late(&e) && may_wait => break,
                        Err(_) => return,
                    }
                    continue;
                }
                _ => {}
            }
            break;
        }
    }
    let number = listener.stream(name.as_deref());
    // Without a website either, nobody here has this name.
    let is_for_websites = number.is_none() && listener.hosts.any().is_some();
    if let Some(number) = number {
        send_on(socket, visitor, way, number, name, came, counted).await;
    } else if is_for_websites {
        meet(socket, visitor, port, None, came, counted);
    }
}

/// Sends a connection on to its application, and writes down how that went.
async fn send_on(
    mut socket: Socket,
    mut visitor: Visitor,
    way: Way,
    number: usize,
    name: Option<String>,
    mut came: Part,
    _counted: Counted,
) {
    let Way { setup, listener } = way;
    let stream = &setup.config().streams[number];
    let told = visitor.way(stream.trust_front.as_ref());
    let client = told.from.ip().to_canonical();
    let since = here().now();
    // Whoever gives out certificates comes from any address, looks at the one for the proof, and leaves, often within the handshake.
    if stream.tls.is_some() && came.windows(PROOF.len()).any(|part| part == PROOF) {
        here().limit(HANDSHAKE);
        if let Some(port) = setup.live.ports.at(listener) {
            encrypt(&mut socket, &mut visitor, port, came).await;
        }
        return;
    }
    let counting = Sending::begin(&setup, stream);
    let moved = [Cell::new(0), Cell::new(0)];
    let count = |way: usize, more: u64| {
        moved[way].set(moved[way].get() + more);
        counting.iter().for_each(|counting| counting.moved(way, more));
    };
    let mut busy = None;
    let ended = 'end: {
        if says(&stream.access, client) == Some(false) {
            break 'end Ended::Denied;
        }
        if stream.tls.is_some() {
            here().limit(HANDSHAKE);
            let Some(port) = setup.live.ports.at(listener) else { break 'end Ended::Handshake };
            let Some(first) = encrypt(&mut socket, &mut visitor, port, came).await else { break 'end Ended::Handshake };
            came = first;
            // Its greeting can come in pieces that hide what it wants.
            if socket.with_tls(|connection| connection.alpn() == Some(PROOF)) == Some(true) {
                return;
            }
        }
        let Some((link, member)) = connect(&setup, stream, client).await else { break 'end Ended::Unreachable };
        let member = busy.insert(member);
        let joined = pin!(async { Ok(join(&socket, &link, stream, &told, came, &count).await) });
        member.unless_over(joined).await.unwrap_or_else(|_| {
            // What breaks off must not look complete.
            net::reset(socket.as_raw_fd());
            Ended::ApplicationLost
        })
    };
    counting.iter().for_each(|counting| counting.end(ended));
    let moved = [moved[0].get(), moved[1].get()];
    Line { client, name: name.as_deref(), busy: busy.as_ref(), moved, since, ended }.write(&setup, number);
}

/// What the logs say about a connection that was sent on, or about the session of a client over UDP.
pub struct Line<'a> {
    pub client: IpAddr,
    pub name: Option<&'a str>,
    pub busy: Option<&'a Busy>,
    /// Bytes that went there, and that came back.
    pub moved: [u64; 2],
    pub since: u64,
    pub ended: Ended,
}

impl Line<'_> {
    pub fn write(&self, setup: &Rc<Setup>, number: usize) {
        let logs = &setup.live.stream_logs[number];
        if logs.is_empty() {
            return;
        }
        let mut time = Vec::new();
        clock::local(false, &mut time);
        let line = format!(
            "{} - - [{}] \"{}\" {} in={} out={} time={:.3} end={}",
            self.client,
            String::from_utf8_lossy(&time),
            self.name.unwrap_or("-"),
            self.busy.map_or("-", |busy| &busy.0.name),
            self.moved[0],
            self.moved[1],
            Duration::from_millis(here().now() - self.since).as_secs_f64(),
            self.ended.word(),
        );
        for &log in logs {
            setup.log_lines.add_with(log, &setup.live.logs[log], |lines| lines.extend_from_slice(format!("{line}\n").as_bytes()));
        }
        setup.tidy();
    }
}

/// What decides about the server for this client, if the configuration names something.
pub fn key_of(group: &Group, client: IpAddr) -> Vec<u8> {
    let mut key = Vec::new();
    for piece in group.key().into_iter().flat_map(|text| &text.0) {
        match piece {
            Piece::Fixed(text) => key.extend_from_slice(text.as_bytes()),
            // The address is all that is known of somebody who does not speak HTTP.
            _ => key.extend_from_slice(client.to_string().as_bytes()),
        }
    }
    key
}

/// The server whose turn it is, without those that were tried.
pub async fn turn(group: &Group, stream: &Stream, key: &[u8], tried: &Tried) -> Option<(usize, Busy)> {
    let mut chosen = group.choose(key, tried, None);
    if matches!(chosen, Err(Refused::Full)) {
        chosen = group.wait(key, tried, None).await;
        if chosen.is_err() {
            complain(stream, &group.members()[0].name, "it has as many connections as its limit allows, as has everybody in its group");
        }
    }
    chosen.ok()
}

/// Connects to the server of an application whose turn it is, or to the next one if it does not answer.
async fn connect(setup: &Setup, stream: &Stream, client: IpAddr) -> Option<(Box<Connected>, Busy)> {
    let group = &setup.groups[stream.app];
    let key = key_of(group, client);
    // What the application learns goes together with the first bytes of the visitor.
    let contact = Contact { from: stream.app_from, ..Contact::default() };
    let mut tried = Tried::default();
    for _ in 0..group.members().len() {
        let (number, busy) = turn(group, stream, &key, &tried).await?;
        let member = &busy.0;
        let since = Instant::now();
        match member.connect(stream.connect, &contact).await {
            Ok(link) => {
                member.health.has_answered();
                member.took(200, since.elapsed());
                return Some((link, busy));
            }
            Err(e) => {
                let fault = Fault::away(&e, stream.connect);
                member.count_failure(Reason::Unreachable, false);
                member.has_failed(|| fault.why().to_owned());
                complain(stream, &member.name, fault.why());
            }
        }
        tried.insert(number);
    }
    None
}

/// Says that a server has not taken what came for it. Once a minute is enough.
pub fn complain(stream: &Stream, application: &str, why: &str) {
    static LAST: AtomicU64 = AtomicU64::new(0);
    if clock::is_first_in_minute(&LAST) {
        let what = if stream.udp.is_some() { "datagram" } else { "connection" };
        say::error!("{}: {application} has not taken a {what}: {why}", stream.names.join(", "));
    }
}

/// What the two directions of a connection know of each other.
struct Both {
    /// It ends when nothing has moved for so long.
    silence: Cell<Duration>,
    after_fin: Duration,
    ended: Cell<Option<Ended>>,
}

/// Connects a visitor with the application, until both are done. `count` hears of all that goes there (0) and comes back (1).
async fn join(socket: &Socket, link: &Socket, stream: &Stream, told: &Told, came: Part, count: &impl Fn(usize, u64)) -> Ended {
    [socket, link].iter().for_each(|side| net::keep_alive(side.as_raw_fd()));
    here().limit(stream.idle);
    count(0, came.len() as u64);
    let mut head = Vec::new();
    if let Some(version) = stream.app_proxy {
        told::write(Some(told), version, &mut head);
    }
    // Nothing is on its way yet that could have failed.
    let _ = match (head.is_empty(), came.is_empty()) {
        (true, _) => link.send(came, false).await,
        (false, true) => link.send(Text::from(head).into(), false).await,
        (false, false) => link.send_both(Text::from(head), came, false).await,
    };
    let both = Both { silence: Cell::new(stream.idle), after_fin: stream.idle_after_fin, ended: Cell::new(None) };
    let visitor = (socket, Ended::Visitor, Ended::VisitorLost);
    let application = (link, Ended::Application, Ended::ApplicationLost);
    let mut there = pin!(pass_on(visitor, application, |length| count(0, length), &both));
    let mut back = pin!(pass_on(application, visitor, |length| count(1, length), &both));
    let is_whole = match first_of(there.as_mut(), back.as_mut()).await {
        Either::First(true) => back.await,
        Either::Second(true) => there.await,
        _ => false,
    };
    // The application may have answered early, and closed while the visitor still speaks. If something of that stayed unread, the kernel
    // would break the connection off and forget what of the answer is still on its way.
    while is_whole && socket.receive().await.is_ok_and(|part| !part.is_empty()) {}
    both.ended.get().unwrap_or(Ended::Idle)
}

/// Passes on what comes from one side until there is no more of it. Both directions count as life. Returns whether the other one may
/// go on. Each side comes with what to say if it is done, and if it is lost.
async fn pass_on(from: (&Socket, Ended, Ended), to: (&Socket, Ended, Ended), count: impl Fn(u64), both: &Both) -> bool {
    let ((from, done, lost), (to, _, refused)) = (from, to);
    let ended = loop {
        let part = match from.receive().await {
            Ok(part) if part.is_empty() => break done,
            Ok(part) => part,
            Err(e) if is_late(&e) => break Ended::Idle,
            Err(_) => break lost,
        };
        here().limit(both.silence.get());
        if part.len() >= from.kind.get().size() {
            from.expect_much();
        }
        let length = part.len() as u64;
        if let Err(e) = to.send(part, false).await {
            break if is_late(&e) { Ended::Idle } else { refused };
        }
        count(length);
    };
    if both.ended.get().is_none() {
        both.ended.set(Some(ended));
    }
    if ended != Ended::Idle {
        both.silence.set(if ended == lost { both.silence.get().min(DRAIN) } else { both.after_fin });
        here().limit(both.silence.get());
        if ended == lost {
            // What breaks off must not look complete to the other side either.
            arrive(to, both.silence.get()).await;
            net::reset(to.as_raw_fd());
            return false;
        }
        // The other side hears that nothing follows, and may finish what it has to say.
        match to.finish().await {
            Ok(()) => {
                to.end();
                return true;
            }
            Err(e) if !is_late(&e) => return true,
            Err(_) => {}
        }
    }
    // It is jetgate that cuts the connection here, and neither of them may take that for an end.
    [from, to].iter().for_each(|side| net::reset(side.as_raw_fd()));
    false
}

/// Waits until one side has got all that was sent to it, as long as some of it still arrives.
async fn arrive(side: &Socket, silence: Duration) {
    if side.flush().await.is_err() {
        return;
    }
    let mut left = net::on_its_way(side.as_raw_fd());
    while left > 0 && !here().is_late() {
        // The kernel does not say when it has arrived.
        sleep(Duration::from_millis(10)).await;
        let now = net::on_its_way(side.as_raw_fd());
        if now < left {
            here().limit(silence);
        }
        left = now;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The greeting of a client that asks for this name, in records of this size.
    fn hello(name: Option<&str>, size: usize) -> Vec<u8> {
        let field = |kind: u16, value: &[u8]| [&kind.to_be_bytes()[..], &(value.len() as u16).to_be_bytes(), value].concat();
        let mut fields = field(43, &[2, 3, 4]);
        if let Some(name) = name {
            let entry = [&[0][..], &(name.len() as u16).to_be_bytes(), name.as_bytes()].concat();
            fields.extend(field(0, &[&(entry.len() as u16).to_be_bytes()[..], &entry].concat()));
        }
        fields.extend(field(51, &[7; 1200]));
        let length = (fields.len() as u16).to_be_bytes();
        let body = [&[3, 3][..], &[9; 32], &[2, 1, 1], &[0, 4, 19, 1, 19, 2], &[1, 0], &length, &fields].concat();
        let whole = [&[1][..], &(body.len() as u32).to_be_bytes()[1..], &body].concat();
        whole.chunks(size).flat_map(|part| [&[22, 3, 1][..], &(part.len() as u16).to_be_bytes(), part].concat()).collect()
    }

    #[test]
    fn finds_the_name_however_it_comes() {
        for size in [1, 7, 100, 16 * 1024] {
            let bytes = hello(Some("DB.Example.com"), size);
            let name = Greeting::Name("db.example.com".into());
            assert_eq!(read(&bytes), name);
            let first = (0..=bytes.len()).find(|&end| read(&bytes[..end]) != Greeting::Partial).unwrap();
            assert!((first..=bytes.len()).all(|end| read(&bytes[..end]) == name), "{size}");
            assert!(first < bytes.len(), "nobody has to wait for what comes behind the name");
        }
    }

    #[test]
    fn what_asks_for_no_name_has_none() {
        assert_eq!(read(&hello(None, 500)), Greeting::Nameless);
        for bytes in [&b"GET / HTTP/1.1\r\n"[..], b"SSH-2.0-x\r\n", b"\x16\x03\x01\0\0", b"\x16\x03\x01\0\x05\x02\0\0\x01\0", b"\x16\x02"] {
            assert_eq!(read(bytes), Greeting::Nameless, "{bytes:?}");
        }
        for odd in ["a b.example.com", "a\n.example.com", "a\".example.com", ""] {
            assert_eq!(read(&hello(Some(odd), 500)), Greeting::Nameless, "{odd:?}");
        }
    }

    #[test]
    fn broken_greetings_do_no_harm() {
        for size in [3, 200] {
            let bytes = hello(Some("db.example.com"), size);
            for place in 0..bytes.len() {
                for value in [0, 1, 0x16, 0x7f, 0xff] {
                    let mut broken = bytes.clone();
                    broken[place] = value;
                    read(&broken);
                    read(&broken[..(place + 40).min(bytes.len())]);
                }
            }
        }
    }
}
