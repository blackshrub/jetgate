//! The messages that a visitor sends over WebSocket. The rules read each of them before the application gets it.
use super::{Known, conclude, say_found};
use crate::{
    http::{self, Body},
    numbers,
    part::{Part, Text},
    records, rules,
    runtime::{give_way, here},
    socket::{End, Socket, pump_both},
    spool::Weight,
};
use config::model::Messages as Wanted;
use firewall::{
    engine::{self, Inspection, Purpose, Verdict},
    program::Mode,
};
use messages::{Frames, Kind, Message, Messages, Packed, Wrong};
use std::{
    cell::{Cell, RefCell},
    hash::{BuildHasher, RandomState},
    io::{self, ErrorKind},
    mem,
    time::{Duration, Instant},
};

const REFUSED: Wrong = Wrong { code: 1008, reason: "message refused" };
const BINARY: Wrong = Wrong { code: 1003, reason: "binary messages are not accepted" };
const TOO_LONG: Wrong = Wrong { code: 1009, reason: "message too long" };
const TOO_MANY: Wrong = Wrong { code: 1013, reason: "try again later" };
/// So long a visitor has to hear why the connection ends.
const GOODBYE: Duration = Duration::from_secs(2);
/// So much of a message may always wait, however much others have waiting.
const LITTLE: usize = 16 * 1024;

/// After so long the other visitors have their turn. Two thousand messages can come at once.
const TURN: Duration = Duration::from_millis(1);

/// Ends each line in the log.
const NOTE: &str = " (WebSocket message)";
const LONGER: &str = ". SecRequestBodyNoFilesLimit in a rule file permits longer ones";
/// What is wrong with an application whose messages the rules cannot read.
pub const STRANGE: &str =
    "the application has agreed on an extension of WebSocket that the rules cannot read. They know permessage-deflate";

const WITH_BODY: &str = "the request opens a WebSocket connection, but it is not GET or has a body. Messages in there would reach the \
                         application without a check";

/// Whether a field `Upgrade` names WebSocket. Applications differ in how closely they look at it.
fn is_websocket(names: Option<&[u8]>) -> bool {
    names.is_some_and(|names| names.windows(9).any(|name| name.eq_ignore_ascii_case(b"websocket")))
}

/// How the rules treat the messages of a connection: whether they hold back what they would refuse. Nothing if they read none.
fn reads(known: &Known, number: usize) -> Option<bool> {
    let settings = &known.area.settings;
    let mode = known.setup.firewall(number).0.program.settings.mode;
    (settings.rule_messages != Wanted::Unread && mode != Mode::Off).then_some(mode == Mode::On && !settings.watch)
}

/// Whether a request that opens a connection has to be refused, because an application may find messages in its body. The rules read that as a
/// body, in which the mask of a message hides everything. The standard permits only GET, and nothing but the head (RFC 6455, section 4.1).
pub fn hides_messages(known: &Known, rules: Option<usize>, asked: Option<&[u8]>, body: Body) -> bool {
    if !is_websocket(asked) || known.gets || known.method() == b"GET" && body == Body::NONE {
        return false;
    }
    let is_refused = rules.and_then(|number| reads(known, number));
    if let Some(is_refused) = is_refused {
        say_found(known, is_refused, format!(" {WITH_BODY}").as_bytes());
    }
    is_refused == Some(true)
}

/// What the rules have to know about a connection before they read its messages.
pub struct Reading {
    /// The number of the rules.
    number: usize,
    packed: Option<Packed>,
}

impl Reading {
    /// Nothing if nobody wants the rules to read what comes over this connection. Err: the application has agreed on something that they
    /// cannot read.
    pub fn of(known: &Known, rules: Option<usize>, asked: Option<&[u8]>, r: &http::Response) -> Result<Option<Self>, ()> {
        let Some((number, holds)) = rules.and_then(|number| Some((number, reads(known, number)?))) else { return Ok(None) };
        if !is_websocket(asked) && !is_websocket(r.upgrade) {
            return Ok(None);
        }
        let extensions = r.headers.iter().filter(|(name, _)| name.eq_ignore_ascii_case(b"sec-websocket-extensions"));
        match messages::agreed(extensions.map(|(_, value)| *value)) {
            Ok(packed) => Ok(Some(Self { number, packed })),
            Err(()) if !holds => {
                say_found(known, false, format!(" {STRANGE}").as_bytes());
                Ok(None)
            }
            Err(()) => Err(()),
        }
    }
}

/// The visitor's end of a connection, as the application sees it: only messages come out of it that the rules have let through.
struct Guarded<'a, 's, E> {
    visitor: &'a E,
    known: &'a Known<'s>,
    /// The number of the rules that read the messages.
    rules: Cell<usize>,
    /// They only write down what they find, and hold nothing back.
    only_watches: bool,
    /// A message may be this long.
    most: usize,
    messages: RefCell<Messages>,
    /// What has come and waits for its turn.
    early: Cell<Part>,
    /// How long the rules have read here since the others had their turn.
    busy: Cell<Duration>,
    /// Whether the message that is judged now is not the only one.
    has_more: Cell<bool>,
    /// What these rules have made of the head of the request, for the other messages of this piece.
    heads: RefCell<Vec<(usize, Verdict, Box<Inspection>)>>,
    /// The time that may pass between two pieces, even of one message.
    silence: Cell<Duration>,
    /// The start of a message whose end has not come yet.
    waiting: RefCell<Vec<u8>>,
    /// Counts it as it is, and once more as the rules will read it.
    weight: Weight,
    /// Where the application is in its own frames, and whether something of it is just on its way.
    frames: Cell<Frames>,
    is_passing: Cell<bool>,
    /// Why nothing more may come from the visitor.
    end: Cell<Option<Wrong>>,
}

/// Passes on everything in both directions, as `pump_both` does, but has the rules read what the visitor says. `early` has come from the
/// visitor already, and `frames` has seen what the application has sent.
pub async fn pump<E: End>(
    (visitor, app): (&E, &Socket),
    known: &Known<'_>,
    reading: Reading,
    early: Part,
    frames: Frames,
    times: (Duration, Duration),
) -> io::Result<()> {
    let guarded = Guarded::new(visitor, known, &reading, early, frames, times.0);
    let result = pump_both(&guarded, app, times).await;
    match guarded.end.get().filter(|_| !guarded.only_watches) {
        Some(wrong) => guarded.part(wrong, app).await,
        None => result,
    }
}

impl<'a, 's, E: End> Guarded<'a, 's, E> {
    fn new(visitor: &'a E, known: &'a Known<'s>, reading: &Reading, early: Part, frames: Frames, silence: Duration) -> Self {
        let settings = &known.setup.firewall(reading.number).0.program.settings;
        let most = settings.message_limit;
        Self {
            visitor,
            known,
            rules: Cell::new(reading.number),
            only_watches: known.area.settings.watch || settings.mode != Mode::On,
            most,
            // One byte more shows that a message is longer.
            messages: RefCell::new(Messages::of_client(reading.packed, most.saturating_add(1))),
            early: Cell::new(early),
            busy: Cell::default(),
            has_more: Cell::default(),
            heads: RefCell::default(),
            silence: Cell::new(silence),
            waiting: RefCell::default(),
            weight: Weight::default(),
            frames: Cell::new(frames),
            is_passing: Cell::new(false),
            end: Cell::new(None),
        }
    }

    /// Tells both sides why the connection ends.
    async fn part(&self, wrong: Wrong, app: &Socket) -> io::Result<()> {
        here().limit(GOODBYE);
        if self.frames.get().is_between() && !self.is_passing.get() {
            let mut frame = Vec::new();
            messages::close(wrong, None, &mut frame);
            self.visitor.pass(Text::from(frame).into()).await?;
        }
        let may_say_more = self.visitor.close().await?;
        let mut frame = Vec::new();
        messages::close(wrong, Some((RandomState::new().hash_one(0) as u32).to_ne_bytes()), &mut frame);
        // The application learns it from the end of the connection too.
        if app.send(Text::from(frame).into(), false).await.is_ok() {
            let _ = End::close(app).await;
        }
        // What is still on its way would have the kernel take back what the visitor has not read yet.
        while may_say_more && !self.visitor.next().await?.is_empty() {}
        Ok(())
    }

    /// Has the rules read what has come. Gives back what may go on now. The rest waits for the end of its message, or goes nowhere any more.
    fn read(&self, part: Part) -> Part {
        if self.end.get().is_some() {
            return part;
        }
        let mut controls = Vec::new();
        let since = Instant::now();
        let next = self.messages.borrow_mut().read_with_controls(
            &part,
            &mut |message| match self.judge(message) {
                Ok(()) => true,
                Err(wrong) => {
                    self.end.set(Some(wrong));
                    false
                }
            },
            (!self.only_watches).then_some(&mut controls),
            &mut || self.busy.get() + since.elapsed() > TURN,
        );
        self.busy.set(self.busy.get() + since.elapsed());
        let is_over = next.read == part.len();
        let part = if is_over {
            part
        } else {
            let (read, rest) = part.split(next.read);
            self.early.set(rest);
            read
        };
        self.has_more.set(!is_over);
        self.known.setup.inspections.borrow_mut().extend(self.heads.borrow_mut().drain(..).map(|head| head.2));
        if let Some(wrong) = next.wrong
            && self.end.replace(Some(wrong)).is_none()
        {
            self.note(wrong.reason, "");
        }
        let mut waiting = self.waiting.borrow_mut();
        let before = waiting.len();
        let goes = if self.only_watches || before == 0 && next.may_go == part.len() {
            part
        } else if !controls.is_empty() {
            // Extract complete heartbeats once and keep the data fragments in wire order.
            waiting.extend_from_slice(&part);
            let mut goes = Text::new();
            goes.extend_from_slice(&waiting[..next.may_go]);
            let (mut from, mut kept) = (next.may_go, 0);
            for range in controls {
                goes.extend_from_slice(&waiting[range.clone()]);
                waiting.copy_within(from..range.start, kept);
                kept += range.start - from;
                from = range.end;
            }
            let left = kept + waiting.len() - from;
            waiting.copy_within(from.., kept);
            waiting.truncate(left);
            goes.into()
        } else {
            let (mut goes, rest) = part.split(next.may_go.saturating_sub(before));
            if next.may_go > 0 && before > 0 {
                waiting.extend_from_slice(&goes);
                goes = Text::from(mem::take(&mut *waiting)).into();
            }
            waiting.extend_from_slice(&rest);
            goes
        };
        let kept = self.messages.borrow().kept();
        self.weight.take(self.weight.get());
        self.weight.add(waiting.len() + kept);
        if self.end.get().is_none() {
            // The heads of its frames come on top. Nobody needs the end of a message that is longer.
            let is_long = kept > self.most || waiting.len() > self.most.saturating_add(self.most / 4).saturating_add(LITTLE);
            if is_long || self.weight.get() > LITTLE && Weight::is_too_much() {
                let wrong = if is_long { TOO_LONG } else { TOO_MANY };
                self.end.set(Some(wrong));
                self.note(wrong.reason, if is_long { LONGER } else { "" });
            }
        }
        if self.end.get().is_some() {
            // Whoever only watches lets the rest pass unread.
            *self.messages.borrow_mut() = Messages::of_client(None, 0);
            self.weight.take(self.weight.get());
        }
        goes
    }

    /// Whether a message may go on.
    fn judge(&self, message: Message<'_>) -> Result<(), Wrong> {
        let is_binary = message.kind == Kind::Binary;
        let wrong = if is_binary && self.known.area.settings.rule_messages != Wanted::All {
            Some((BINARY, ". If the application needs them, write: rules websocket on binary"))
        } else if message.content.len() > self.most {
            Some((TOO_LONG, LONGER))
        } else {
            None
        };
        if let Some((wrong, hint)) = wrong {
            self.note(wrong.reason, hint);
            return if self.only_watches { Ok(()) } else { Err(wrong) };
        }
        if is_binary && !is_text(message.content) {
            self.count(numbers::Verdict::Passed);
            return Ok(());
        }
        let number = self.rules.get();
        let (mut is_fine, mut t) = self.ask(number, message.content);
        if !is_fine && let Some(trial) = self.known.setup.trial(number) {
            // New rules are on trial: what the ones before let pass goes on, and they read the rest of the connection.
            let (was_fine, mut other) = self.ask(trial.before, message.content);
            if was_fine {
                mem::swap(&mut t, &mut other);
                self.write_down(number, other, false, &format!("{NOTE}{}", trial.note));
                rules::disagree(trial.set);
                self.rules.set(trial.before);
                is_fine = true;
            } else {
                self.known.setup.inspections.borrow_mut().push(other);
            }
        }
        self.count(self.write_down(self.rules.get(), t, !is_fine, NOTE));
        self.has_more.set(true);
        if is_fine { Ok(()) } else { Err(REFUSED) }
    }

    /// Whether these rules let a message pass, and what they have seen.
    fn ask(&self, number: usize, content: &[u8]) -> (bool, Box<Inspection>) {
        let setup = self.known.setup;
        let mut t = setup.inspections.borrow_mut().pop().unwrap_or_default();
        let (firewall, watch) = setup.firewall(number);
        let (mut watch, mut heads) = (watch.borrow_mut(), self.heads.borrow_mut());
        let verdict = if let Some((_, verdict, head)) = heads.iter().find(|head| head.0 == number) {
            if *verdict == Verdict::Pass { firewall.next_message(&mut watch, &mut t, head, content) } else { verdict.clone() }
        } else if self.has_more.get() {
            // The head can be a thousand times as long as the message.
            let mut head = setup.inspections.borrow_mut().pop().unwrap_or_default();
            let verdict = self.request(|r| firewall.request_head(&mut watch, &mut head, r));
            let result = if verdict == Verdict::Pass { firewall.next_message(&mut watch, &mut t, &head, content) } else { verdict.clone() };
            heads.push((number, verdict, head));
            result
        } else {
            self.request(|r| firewall.message(&mut watch, &mut t, r, content))
        };
        (verdict == Verdict::Pass, t)
    }

    /// Asks the rules about the request that has opened the connection.
    fn request(&self, ask: impl FnOnce(&engine::Request) -> Verdict) -> Verdict {
        let mut fields = http::Fields::new();
        let Some(r) = http::request_again(&self.known.head, &mut fields) else { return Verdict::Drop };
        ask(&engine::Request {
            method: r.method,
            target: r.target,
            protocol: r.version,
            headers: r.headers,
            client: self.known.client,
            server: self.known.visitor.server,
            watch: self.only_watches,
            purpose: Purpose::Page,
            // It was counted when the connection began.
            is_counted: true,
        })
    }

    /// Writes down what the rules have found in a message.
    fn write_down(&self, number: usize, mut t: Box<Inspection>, is_refused: bool, note: &str) -> numbers::Verdict {
        let (known, setup) = (self.known, self.known.setup);
        let verdict = conclude(setup, number, &mut t, known, is_refused, note);
        records::write(setup, &setup.firewall(number).0.program, &t, known, setup.records(number, &known.area.settings));
        setup.inspections.borrow_mut().push(t);
        verdict
    }

    /// Writes into the log why a message may not go on, if it was no rule that said so.
    fn note(&self, reason: &str, hint: &str) {
        self.count(if self.only_watches { numbers::Verdict::Noticed } else { numbers::Verdict::Refused });
        say_found(self.known, !self.only_watches, format!(" {reason}{NOTE}{hint}").as_bytes());
    }

    fn count(&self, verdict: numbers::Verdict) {
        self.known.setup.numbers(self.known.site).into_iter().for_each(|site| site.borrow_mut().add_message(verdict));
    }
}

impl<E: End> End for Guarded<'_, '_, E> {
    async fn next(&self) -> io::Result<Part> {
        loop {
            if self.end.get().is_some() && !self.only_watches {
                return Err(ErrorKind::PermissionDenied.into());
            }
            let early = self.early.replace(Part::EMPTY);
            let part = if early.is_empty() { self.visitor.next().await? } else { early };
            // Nobody gets a message without its end.
            if part.is_empty() {
                return Ok(part);
            }
            let part = self.read(part);
            if self.busy.get() > TURN {
                self.busy.take();
                give_way().await;
            }
            if !part.is_empty() {
                return Ok(part);
            }
            // The pump has seen nothing yet, but the visitor is still speaking.
            here().limit(self.silence.get());
        }
    }

    async fn pass(&self, part: Part) -> io::Result<()> {
        let mut frames = self.frames.get();
        frames.follow(&part);
        self.is_passing.set(true);
        self.visitor.pass(part).await?;
        self.is_passing.set(false);
        self.frames.set(frames);
        Ok(())
    }

    async fn close(&self) -> io::Result<bool> {
        self.visitor.close().await
    }

    fn hurry(&self, time: Duration) {
        self.silence.set(time);
        self.visitor.hurry(time);
    }
}

/// Whether a binary message is a text after all. Only then can the rules read it.
fn is_text(content: &[u8]) -> bool {
    let end = content.iter().rposition(|&byte| byte != 0).map_or(0, |last| last + 1);
    let is_sign = |byte: &u8| *byte < b' ' && !matches!(byte, b'\t' | b'\n' | b'\r' | 0x1e);
    !content[..end].iter().any(is_sign) && str::from_utf8(&content[..end]).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn some_binary_messages_are_texts() {
        for text in [&b""[..], b"hello", b"{\"a\": 1}\n", b"SEND\n\nhello\0", b"{}\x1e", "Selamat pagi \u{1f600}".as_bytes()] {
            assert!(is_text(text), "{}", text.escape_ascii());
        }
        for other in [&b"\x0a\x05hello"[..], b"hello\xff", b"\0hello", b"\x82\xa1a\x01"] {
            assert!(!is_text(other), "{}", other.escape_ascii());
        }
    }
}
