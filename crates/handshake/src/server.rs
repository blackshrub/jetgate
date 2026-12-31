//! From the first message of the client to its last one.
use crate::{
    Alert, Group, Hello, Identity, Secret, Suite,
    hello::{self, TLS13, write_extensions, write_hello},
    schedule::{Schedule, Transcript},
};
use aws_lc_rs::rand;
use std::{collections::VecDeque, sync::Arc};

/// No honest message of a client is longer. The keys against quantum computers take 1.2 to 1.6 KB of it.
const LONGEST: usize = 1 << 16;
const FINISHED: u8 = 20;
const TICKET: u8 = 4;

/// Which keys protect a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// None, or those that everybody knows.
    Initial,
    Handshake,
    Application,
}

/// The secrets for both directions, from which QUIC and TCP make their keys.
#[derive(Clone)]
pub struct Keys {
    pub suite: Suite,
    pub ours: Secret,
    pub theirs: Secret,
}

/// What the caller has to do, in this order.
pub enum Step {
    Send(Level, Vec<u8>),
    /// These keys are for all that comes after this step in either direction.
    Keys(Level, Keys),
}

/// Seals what the server wants to have again from a client that comes back.
pub trait Tickets: Send + Sync {
    fn seal(&self, text: &[u8]) -> Option<Vec<u8>>;
    /// None for a ticket that is damaged, too old or not from here.
    fn open(&self, ticket: &[u8]) -> Option<Vec<u8>>;
    /// In seconds, at most seven days.
    fn lifetime(&self) -> u32;
}

/// What a client gets that asks for a site.
#[derive(Clone)]
pub struct Site {
    /// The first one that the client can check is used.
    pub identities: Vec<Arc<Identity>>,
    /// The most wanted first.
    pub suites: Vec<Suite>,
    pub groups: Vec<Group>,
    pub protocols: Vec<Box<[u8]>>,
    pub tickets: Option<Arc<dyn Tickets>>,
}

impl Site {
    /// With all suites and groups, and without tickets.
    pub fn new(identities: Vec<Arc<Identity>>, protocol: &[u8]) -> Self {
        Self { identities, suites: Suite::ALL.to_vec(), groups: Group::ALL.to_vec(), protocols: vec![protocol.into()], tickets: None }
    }
}

pub trait Sites: Send + Sync {
    fn choose(&self, hello: &Hello) -> Result<Arc<Site>, Alert>;
}

/// The same site for every name.
pub struct One(pub Arc<Site>);

impl Sites for One {
    fn choose(&self, _: &Hello) -> Result<Arc<Site>, Alert> {
        Ok(self.0.clone())
    }
}

/// What the handshake has found out.
#[derive(Clone, Debug, Default)]
pub struct Found {
    /// The site that the client wants, in small letters.
    pub name: Option<Box<str>>,
    pub suite: Option<Suite>,
    pub group: Option<Group>,
    pub protocol: Option<Box<[u8]>>,
    pub is_resumed: bool,
    /// The transport parameters of the client. They are only proven when the handshake is over.
    pub quic: Option<Box<[u8]>>,
}

/// What stays between the HelloRetryRequest and the second first message.
struct Retry {
    suite: Suite,
    group: Group,
    transcript: Transcript,
}

struct Proof {
    identity: Arc<Identity>,
    scheme: u16,
}

/// What is known once the client has said hello.
struct Known {
    suite: Suite,
    schedule: Schedule,
    transcript: Transcript,
    keys: Keys,
    tickets: Option<Arc<dyn Tickets>>,
}

enum State {
    Hello(Option<Box<Retry>>),
    /// The first answer is made. Without a proof the client comes back with a ticket.
    Answered(Box<Known>, Option<Proof>),
    /// The last message of the client is missing, for which the transcript stands still.
    Waiting(Box<Known>),
    Over,
    /// It has ended with an alert. This is what every step leaves behind until it has gone well.
    Failed,
}

pub struct Server {
    sites: Arc<dyn Sites>,
    /// Our transport parameters. None: this is TCP.
    quic: Option<Box<[u8]>>,
    state: State,
    /// The start of a message whose rest has not come yet.
    buffer: Vec<u8>,
    steps: VecDeque<Step>,
    found: Found,
    /// Seconds since 1970, for tickets.
    now: u64,
}

impl Server {
    pub fn new(sites: Arc<dyn Sites>, quic: Option<Box<[u8]>>, now: u64) -> Self {
        let (state, found) = (State::Hello(None), Found::default());
        Self { sites, quic, state, buffer: Vec::new(), steps: VecDeque::new(), found, now }
    }

    pub fn found(&self) -> &Found {
        &self.found
    }

    /// Whether the client has proven that it has the same keys. Never true after an alert.
    pub fn is_over(&self) -> bool {
        matches!(self.state, State::Over)
    }

    /// What was found, without the rest, which nobody needs any more.
    pub fn into_found(self) -> Found {
        self.found
    }

    /// Whether the next step makes a signature that takes longer than a packet. What came before it can go out first.
    pub fn is_slow_next(&self) -> bool {
        self.steps.is_empty() && matches!(&self.state, State::Answered(_, Some(proof)) if proof.identity.is_slow())
    }

    /// Takes what the client has sent under these keys, in order, cut at any place. `step` has to be asked until it gives nothing
    /// before more is read.
    pub fn read(&mut self, level: Level, bytes: &[u8]) -> Result<(), Alert> {
        let result = self.take(level, bytes);
        if result.is_err() {
            // Nothing that was ready before the mistake came to light may still go out.
            (self.state, self.buffer) = (State::Failed, Vec::new());
            self.steps.clear();
        }
        result
    }

    fn take(&mut self, level: Level, bytes: &[u8]) -> Result<(), Alert> {
        let expected = match self.state {
            State::Hello(_) => Level::Initial,
            State::Answered(..) | State::Waiting(_) => Level::Handshake,
            // Nothing that a client may say afterwards has a meaning here. Changes of keys are up to the records.
            State::Over | State::Failed => return Err(Alert::UnexpectedMessage),
        };
        if level != expected {
            return Err(Alert::UnexpectedMessage);
        }
        self.buffer.extend_from_slice(bytes);
        let Some(head) = self.buffer.first_chunk::<4>() else { return Ok(()) };
        let kind = if level == Level::Initial { 1 } else { FINISHED };
        if head[0] != kind {
            return Err(Alert::UnexpectedMessage);
        }
        let size = 4 + (u32::from_be_bytes(*head) & 0xff_ffff) as usize;
        if size > LONGEST {
            return Err(Alert::DecodeError);
        }
        if self.buffer.len() < size {
            return Ok(());
        }
        // The keys change after each message of the client, so none can stand behind it.
        if self.buffer.len() > size {
            return Err(Alert::UnexpectedMessage);
        }
        let message = std::mem::take(&mut self.buffer);
        match std::mem::replace(&mut self.state, State::Failed) {
            State::Hello(retry) => self.hello(&message, retry),
            State::Waiting(known) => self.finish(&message, *known),
            _ => Err(Alert::UnexpectedMessage),
        }
    }

    /// The next thing to do, or nothing until the client has sent more.
    pub fn step(&mut self) -> Result<Option<Step>, Alert> {
        if self.steps.is_empty() && matches!(self.state, State::Answered(..)) {
            let State::Answered(known, proof) = std::mem::replace(&mut self.state, State::Failed) else { unreachable!() };
            self.prove(*known, proof)?;
        }
        Ok(self.steps.pop_front())
    }

    fn hello(&mut self, message: &[u8], retry: Option<Box<Retry>>) -> Result<(), Alert> {
        let hello = Hello::read(message)?;
        if !hello.versions.contains(TLS13) {
            return Err(Alert::ProtocolVersion);
        }
        match (&self.quic, hello.quic) {
            (Some(_), None) => return Err(Alert::MissingExtension),
            (None, Some(_)) => return Err(Alert::UnsupportedExtension),
            // That id only exists for old boxes between client and server, and those do not see it here: RFC 9001 section 8.4.
            (Some(_), _) if !hello.session.is_empty() => return Err(Alert::IllegalParameter),
            _ => {}
        }
        let site = self.sites.choose(&hello)?;
        let suite = suite(&site, &hello)?;
        let (group, share) = group(&site, &hello)?;
        let (mut transcript, is_second) = match retry {
            Some(retry) if retry.suite == suite && retry.group == group && share.is_some() => (retry.transcript, true),
            Some(_) => return Err(Alert::IllegalParameter),
            None => (Transcript::new(suite.hash()), false),
        };
        let Some(share) = share else {
            let (mut transcript, mut out) = (Transcript::after_retry(suite.hash(), message), Vec::new());
            write_hello(None, hello.session, suite as u16, group as u16, &[], None, &mut out);
            transcript.add(&out);
            self.steps.push_back(Step::Send(Level::Initial, out));
            self.state = State::Hello(Some(Box::new(Retry { suite, group, transcript })));
            return Ok(());
        };
        let protocol = protocol(&site, &hello, self.quic.is_some())?;
        let ticket = self.ticket(&site, &hello, suite, message, is_second.then_some(&transcript))?;
        transcript.add(message);
        let (key, shared) = group.answer(share)?;
        let mut random = [0; 32];
        rand::fill(&mut random).map_err(|_| Alert::InternalError)?;
        let mut out = Vec::new();
        write_hello(Some(&random), hello.session, suite as u16, group as u16, &key, ticket.as_ref().map(|(at, _)| *at), &mut out);
        transcript.add(&out);
        self.steps.push_back(Step::Send(Level::Initial, out));
        let mut schedule = Schedule::new(suite.hash(), ticket.as_ref().map(|(_, secret)| secret));
        schedule.next(Some(&shared));
        let now = transcript.now();
        let secret = |label| schedule.secret(label, now.as_ref());
        let keys = Keys { suite, ours: secret("s hs traffic"), theirs: secret("c hs traffic") };
        self.steps.push_back(Step::Keys(Level::Handshake, keys.clone()));
        let proof = match ticket {
            Some(_) => None,
            None => {
                let mut fitting = site.identities.iter().filter_map(|one| Some((one, one.scheme(hello.schemes)?)));
                let (identity, scheme) = fitting.next().ok_or(Alert::HandshakeFailure)?;
                Some(Proof { identity: identity.clone(), scheme })
            }
        };
        let mut out = Vec::new();
        write_extensions(hello.name.is_some() && proof.is_some(), protocol, self.quic.as_deref(), &mut out);
        if let Some(proof) = &proof {
            out.extend_from_slice(proof.identity.message(hello.compressions));
        }
        transcript.add(&out);
        self.steps.push_back(Step::Send(Level::Handshake, out));
        self.found = Found {
            name: hello.name.map(|name| name.to_ascii_lowercase().into()),
            suite: Some(suite),
            group: Some(group),
            protocol: protocol.map(Into::into),
            is_resumed: proof.is_none(),
            quic: hello.quic.map(Into::into),
        };
        // Without this mode the client could not use a ticket of ours.
        let tickets = site.tickets.clone().filter(|_| hello.has_ticket_mode);
        self.state = State::Answered(Box::new(Known { suite, schedule, transcript, keys, tickets }), proof);
        Ok(())
    }

    /// Finds the ticket that this client comes back with. A ticket that is not good for this handshake costs only the long way,
    /// but a wrong proof for a good one ends it: RFC 8446 section 4.2.11.
    fn ticket(
        &self,
        site: &Site,
        hello: &Hello,
        suite: Suite,
        message: &[u8],
        before: Option<&Transcript>,
    ) -> Result<Option<(u16, Secret)>, Alert> {
        let Some(offer) = hello.ticket else { return Ok(None) };
        let Some(tickets) = site.tickets.as_ref().filter(|_| hello.has_ticket_mode) else { return Ok(None) };
        // Clients send one or two. Each one costs a decryption.
        for (at, (ticket, binder)) in offer.iter().take(4).enumerate() {
            let Some(text) = tickets.open(ticket) else { continue };
            let Some(secret) = remember(&text, hello.name, suite, self.now, tickets.lifetime()) else { continue };
            let signed = &message[..offer.signed];
            let transcript = before.map_or_else(|| Transcript::new(suite.hash()).with(signed), |before| before.with(signed));
            let key = Schedule::new(suite.hash(), Some(&secret)).binder();
            return key.is_finished(transcript.as_ref(), binder).then_some(Some((at as u16, secret))).ok_or(Alert::DecryptError);
        }
        Ok(None)
    }

    /// The signature and the end of our side. From here on the server may already send its answers.
    fn prove(&mut self, mut known: Known, proof: Option<Proof>) -> Result<(), Alert> {
        let mut out = Vec::new();
        if let Some(Proof { identity, scheme }) = proof {
            identity.verify(scheme, known.transcript.now().as_ref(), &mut out).ok_or(Alert::InternalError)?;
            known.transcript.add(&out);
        }
        let start = out.len();
        let finished = known.keys.ours.finished(known.transcript.now().as_ref());
        hello::message(FINISHED, &mut out, |out| out.extend_from_slice(finished.as_ref()));
        known.transcript.add(&out[start..]);
        self.steps.push_back(Step::Send(Level::Handshake, out));
        known.schedule.next(None);
        let now = known.transcript.now();
        let secret = |label| known.schedule.secret(label, now.as_ref());
        let keys = Keys { suite: known.suite, ours: secret("s ap traffic"), theirs: secret("c ap traffic") };
        self.steps.push_back(Step::Keys(Level::Application, keys));
        self.state = State::Waiting(Box::new(known));
        Ok(())
    }

    fn finish(&mut self, message: &[u8], mut known: Known) -> Result<(), Alert> {
        if !known.keys.theirs.is_finished(known.transcript.now().as_ref(), &message[4..]) {
            // Only the length can be wrong without a wrong key.
            return Err(if message.len() == 4 + known.suite.hash().size() { Alert::DecryptError } else { Alert::DecodeError });
        }
        known.transcript.add(message);
        self.state = State::Over;
        let Some(tickets) = known.tickets else { return Ok(()) };
        // Each connection gives one ticket, so its number can always be the same.
        let nonce = [0];
        let secret = known.schedule.secret("res master", known.transcript.now().as_ref()).expand("resumption", &nonce);
        let mut age = [0; 4];
        let sealed = tickets.seal(&note(&secret, self.found.name.as_deref(), self.now));
        // Without a ticket the client takes the long way next time, and that is all.
        let (Some(sealed), Ok(())) = (sealed, rand::fill(&mut age)) else { return Ok(()) };
        let mut out = Vec::new();
        hello::message(TICKET, &mut out, |out| {
            out.extend_from_slice(&tickets.lifetime().to_be_bytes());
            out.extend_from_slice(&age);
            out.extend_from_slice(&[1, nonce[0]]);
            hello::list(out, |out| out.extend_from_slice(&sealed));
            out.extend_from_slice(&[0; 2]);
        });
        self.steps.push_back(Step::Send(Level::Application, out));
        Ok(())
    }
}

/// Our order, except for devices without hardware for AES, which put ChaCha20 first.
fn suite(site: &Site, hello: &Hello) -> Result<Suite, Alert> {
    let wanted = hello.suites.first().and_then(Suite::from_number).filter(|suite| *suite == Suite::Chacha20 && site.suites.contains(suite));
    let ours = || site.suites.iter().copied().find(|suite| hello.suites.contains(*suite as u16));
    wanted.or_else(ours).ok_or(Alert::HandshakeFailure)
}

/// A group that holds against quantum computers whenever the client knows one, even if it has to be asked again for its key. Among
/// equals one whose key is there.
fn group<'a>(site: &Site, hello: &Hello<'a>) -> Result<(Group, Option<&'a [u8]>), Alert> {
    let mut best: Option<(Group, Option<&[u8]>)> = None;
    for group in site.groups.iter().copied().filter(|group| hello.groups.contains(*group as u16)) {
        let share = hello.share(group as u16)?;
        let rank = |group: Group, share: Option<&[u8]>| (group.is_quantum_safe(), share.is_some());
        if best.is_none_or(|(other, theirs)| rank(group, share) > rank(other, theirs)) {
            best = Some((group, share));
        }
    }
    best.ok_or(if hello.groups.iter().next().is_none() { Alert::MissingExtension } else { Alert::HandshakeFailure })
}

fn protocol<'a>(site: &'a Site, hello: &Hello, is_quic: bool) -> Result<Option<&'a [u8]>, Alert> {
    let common = site.protocols.iter().find(|ours| hello.protocols().any(|theirs| theirs == &ours[..]));
    let may_be_missing = !is_quic && (hello.protocols().next().is_none() || site.protocols.is_empty());
    if common.is_none() && !may_be_missing { Err(Alert::NoApplicationProtocol) } else { Ok(common.map(|protocol| &protocol[..])) }
}

/// What a ticket holds: a version, the time, the secret and the name of the site.
fn note(secret: &Secret, name: Option<&str>, now: u64) -> Vec<u8> {
    let size = secret.bytes().len() as u8;
    [&[1], &now.to_be_bytes()[..], &[size], secret.bytes(), name.unwrap_or_default().as_bytes()].concat()
}

/// The secret, if the ticket is good for this site and suite.
fn remember(text: &[u8], name: Option<&str>, suite: Suite, now: u64, lifetime: u32) -> Option<Secret> {
    let (time, rest) = text.strip_prefix(&[1])?.split_first_chunk()?;
    let (size, rest) = rest.split_first()?;
    let (secret, site) = rest.split_at_checked((*size).into())?;
    // A clock that was set back makes tickets from the future, and those are as good as new.
    let is_young = now.saturating_sub(u64::from_be_bytes(*time)) < lifetime.into();
    if is_young && site.eq_ignore_ascii_case(name.unwrap_or_default().as_bytes()) { Secret::new(suite.hash(), secret) } else { None }
}
