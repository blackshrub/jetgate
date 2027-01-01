//! The messages that a visitor sends over WebSocket. The rules read each of them before the application gets it.
use super::{AT_ONCE, Known, Shown, conclude, elsewhere, say_found};
use crate::{
    http::{self, Body},
    numbers,
    part::{Part, Text},
    records,
    reuse::Reused,
    rules,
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

/// What rules say about a message: whether it may go on, and what they have seen.
type Opinion = (bool, Box<Inspection>);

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
    /// Whether these rules can take long, or those before them while they are on trial.
    is_slow: bool,
    /// A message that is judged on another thread, and its bytes as they came. They go on after everything before it, and once it is judged.
    /// Both count until then, because the application can be slow to take what comes before.
    later: RefCell<Option<(Vec<u8>, Part, Weight)>>,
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
        let setup = known.setup;
        let settings = &setup.firewall(reading.number).0.program.settings;
        let most = settings.message_limit;
        // An answer has nothing to do with a message.
        let is_slow = |number: usize| [1, 2, 5].iter().any(|phase| setup.firewall(number).0.is_slow(*phase));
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
            is_slow: is_slow(reading.number) || setup.trial(reading.number).is_some_and(|trial| is_slow(trial.before)),
            later: RefCell::default(),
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
            &mut || self.later.borrow().is_some() || self.busy.get() + since.elapsed() > TURN,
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
        let mut later = self.later.borrow_mut();
        let Some((content, held, weight)) = &mut *later else { return goes };
        // Those who only watch have let the start of the message go already, and nobody loses what stands before it.
        let start = if self.only_watches { 0 } else { goes.len() - next.last };
        let (goes, last) = goes.split(start);
        *held = kept_apart(last);
        self.early.set(kept_apart(self.early.replace(Part::EMPTY)));
        weight.add(content.len() + held.len());
        if weight.get() > LITTLE && Weight::is_too_much() {
            self.note(TOO_MANY.reason, "");
            let held = later.take().map(|later| later.1);
            if self.only_watches {
                return held.unwrap_or(Part::EMPTY);
            }
            self.end.set(Some(TOO_MANY));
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
        if self.is_slow || message.content.len() > AT_ONCE {
            *self.later.borrow_mut() = Some((message.content.to_vec(), Part::EMPTY, Weight::default()));
            return Ok(());
        }
        let number = self.rules.get();
        let now = self.ask(number, message.content);
        let trial = self.known.setup.trial(number).filter(|_| !now.0);
        let result = self.settle(number, now, trial.map(|trial| self.ask(trial.before, message.content)));
        self.has_more.set(true);
        result
    }

    /// The same for a message that can take long. Another thread judges it, and the other visitors of this worker do not wait.
    async fn judge_elsewhere(&self, content: Vec<u8>) -> Result<(), Wrong> {
        let number = self.rules.get();
        let opinions = async {
            let (now, content) = self.ask_elsewhere(number, content).await?;
            let before = match self.known.setup.trial(number).filter(|_| !now.0) {
                Some(trial) => Some(self.ask_elsewhere(trial.before, content).await?.0),
                None => None,
            };
            Some((now, before))
        };
        if let Some((now, before)) = opinions.await {
            return self.settle(number, now, before);
        }
        self.note(TOO_MANY.reason, "");
        if self.only_watches { Ok(()) } else { Err(TOO_MANY) }
    }

    /// Like `ask`, on another thread. Gives the message back. Nothing if there is no time for it.
    async fn ask_elsewhere(&self, number: usize, content: Vec<u8>) -> Option<(Opinion, Vec<u8>)> {
        let (known, setup) = (self.known, self.known.setup);
        let shown = {
            let mut fields = http::Fields::new();
            let r = http::request_again(&known.head, &mut fields)?;
            Shown::new(known, &known.area.settings, &r, Purpose::Page, self.only_watches, true)
        };
        let (judge, mut t) = (setup.live.judge(number), setup.inspections.borrow_mut().pop().unwrap_or_default());
        let work = move |worker: &mut engine::Worker| {
            let firewall = judge.firewall();
            let verdict = shown.ask(|request| firewall.message(worker, &mut t, request, &content));
            // The last phase can take long too. It changes nothing for anybody else, because messages do not count.
            firewall.finish(worker, &mut t);
            ((verdict == Verdict::Pass, t), content)
        };
        elsewhere(known.client.ip(), work).await
    }

    /// Writes down what these rules say about a message, and decides. `before` is what the rules before them say, if there are some and these
    /// ones refuse it.
    fn settle(&self, number: usize, (mut is_fine, mut t): Opinion, before: Option<Opinion>) -> Result<(), Wrong> {
        if let Some((was_fine, mut other)) = before
            && let Some(trial) = self.known.setup.trial(number)
        {
            // New rules are on trial: what the ones before let pass goes on, and they read the rest of the connection.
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
        if is_fine { Ok(()) } else { Err(REFUSED) }
    }

    /// Whether these rules let a message pass, and what they have seen.
    fn ask(&self, number: usize, content: &[u8]) -> Opinion {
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
            let later = self.later.take();
            if let Some((content, held, _weight)) = later {
                if let Err(wrong) = Reused::beside(|| self.judge_elsewhere(content)).await {
                    self.end.set(Some(wrong));
                    continue;
                }
                return Ok(held);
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

/// The same bytes for a longer time. What the kernel has lent goes back to it.
fn kept_apart(part: Part) -> Part {
    if part.is_lent() { Text::from(part.into_bytes()).into() } else { part }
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
    use crate::{
        doors::Door,
        exchange,
        known::Visitor,
        runtime,
        setup::{Live, Setup},
        why::Quotes,
    };
    use std::{net::SocketAddr, path::Path, rc::Rc, sync::Arc};

    const TEXT: u8 = 0x81;

    /// A visitor whose connection nobody reads or writes here.
    struct Silent;

    impl End for Silent {
        async fn next(&self) -> io::Result<Part> {
            Ok(Part::EMPTY)
        }

        async fn pass(&self, _: Part) -> io::Result<()> {
            Ok(())
        }

        async fn close(&self) -> io::Result<bool> {
            Ok(false)
        }
    }

    /// A long message waits until the application has taken what came before it. It takes room all that time, not only while it is judged.
    #[test]
    fn a_long_message_counts_from_the_moment_it_has_come() {
        let server: SocketAddr = "127.0.0.1:80".parse().unwrap();
        // The mask of these frames changes nothing.
        let short = [&[TEXT, 0x80 | 5, 0, 0, 0, 0], &b"hello"[..]].concat();
        let long = [&[TEXT, 0xff][..], &1_000_000_u64.to_be_bytes(), &[0; 4], &[b'a'; 1_000_000]].concat();
        runtime::stand_in().unwrap();
        for only_watches in [false, true] {
            let rules = if only_watches { "rules watch\n" } else { "" };
            let text = format!("log off\nhttp://example.org {{\n{rules}rules websocket on\napp http://127.0.0.1:1\n}}\n");
            let mut checked = config::report::check_text("jetgate.conf", text, "");
            let config = checked.config.take().unwrap();
            let place = |at| checked.sources.place(at);
            let mut live =
                Live::new(config, Path::new("."), &place, &|config| Arc::new(Quotes::new(config, &checked)), None, true).unwrap();
            live.doors = vec![Some(Door { address: Some(server), listener: 0, has_quic: false })];
            let (setup, visitor) = (Rc::new(Setup::new(Arc::new(live), None, 0)), Visitor::new(server, server));
            let mut fields = http::Fields::new();
            let http::Head::Ok(r) = http::request(b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n", &mut fields) else { panic!() };
            let plan = exchange::tried(&setup, &visitor, &r);
            let reading = Reading { number: 0, packed: None };
            // What goes on at once after this piece has come.
            let come = |piece: &[u8]| {
                let guarded = Guarded::new(&Silent, plan.outcome().0, &reading, Part::EMPTY, Frames::default(), GOODBYE);
                assert_eq!(guarded.only_watches, only_watches);
                let goes = guarded.read(Text::from(piece.to_vec()).into()).len();
                (guarded, goes)
            };
            let waits = |guarded: &Guarded<'_, '_, Silent>| guarded.later.borrow().is_some();
            let mut all = Vec::new();
            let (last, goes) = loop {
                let (next, goes) = come(&long);
                if !waits(&next) {
                    break (next, goes);
                }
                assert_eq!((next.end.get(), goes), (None, 0));
                all.push(next);
                assert!(all.len() < 100, "{} long messages wait", all.len());
            };
            // Without room the connection ends, and whoever only watches lets the message go unread.
            let wanted = if only_watches { (None, long.len()) } else { (Some(TOO_MANY), 0) };
            assert_eq!((last.end.get(), goes), wanted);
            // A short message needs no room.
            let (next, goes) = come(&short);
            assert_eq!((next.end.get(), goes), (None, short.len()));
            // There is room again as soon as one of them no longer waits.
            assert!(all.pop().is_some());
            assert!(waits(&come(&long).0));
        }
    }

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
