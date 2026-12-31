//! Who is really where: Retry and its tokens, RFC 9000 section 8.1, and clients that change their address, sections 8.2 and 9.
use crate::packet::{ConnectionId, VERSION};
use aws_lc_rs::aead::{AES_128_GCM, AES_256_GCM_SIV, Aad, LessSafeKey, NONCE_LEN, Nonce, RandomizedNonceKey, UnboundKey};
use aws_lc_rs::rand;
use std::net::{IpAddr, SocketAddr};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

const TAG: usize = 16;
/// A client answers a Retry at once, so a token that was read on the way is soon worth nothing.
const TOKEN_SECONDS: u64 = 15;
/// The clock may be set back by this much between the Retry and its answer.
const CLOCK_SECONDS: u64 = 1;

/// What the token of an Initial says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proof {
    /// The address is real. This is the id that the client chose first.
    Good(ConnectionId),
    /// The same, but the client was too slow. It takes no second Retry, RFC 9000 section 17.2.5.2.
    Late,
    /// There is no token, or it is not ours for this address.
    None,
}

/// Proves that a client gets what is sent to its address, without a memory of it on our side.
pub struct Tokens {
    key: RandomizedNonceKey,
}

impl Tokens {
    const LONGEST: usize = NONCE_LEN + 8 + ConnectionId::LONGEST + TAG;

    /// The secret must have no other use. All workers need the same one, because the answer can reach another worker.
    pub fn new(secret: &[u8; 32]) -> Option<Self> {
        Some(Self { key: RandomizedNonceKey::new(&AES_256_GCM_SIV, secret).ok()? })
    }

    /// `original` is the id that the client chose, `ours` the one that the Retry gives it.
    pub fn seal(&self, now: u64, from: SocketAddr, original: &ConnectionId, ours: &ConnectionId) -> Option<Vec<u8>> {
        let mut token = Vec::with_capacity(Self::LONGEST);
        token.extend_from_slice(&[0; NONCE_LEN]);
        token.extend_from_slice(&now.to_be_bytes());
        token.extend_from_slice(original);
        let (nonce, secret) = token.split_at_mut_checked(NONCE_LEN)?;
        let (random, tag) = self.key.seal_in_place_separate_tag(bound_to(from, ours), secret).ok()?;
        nonce.copy_from_slice(random.as_ref());
        token.extend_from_slice(tag.as_ref());
        Some(token)
    }

    /// `ours` is the destination of the Initial that brings the token.
    pub fn open(&self, now: u64, from: SocketAddr, ours: &ConnectionId, token: &[u8]) -> Proof {
        let Some((time, original)) = self.read(from, ours, token) else { return Proof::None };
        let in_time = now.saturating_sub(time) <= TOKEN_SECONDS && time.saturating_sub(now) <= CLOCK_SECONDS;
        if in_time { Proof::Good(original) } else { Proof::Late }
    }

    fn read(&self, from: SocketAddr, ours: &ConnectionId, token: &[u8]) -> Option<(u64, ConnectionId)> {
        let mut copy = [0; Self::LONGEST];
        let copy = copy.get_mut(..token.len())?;
        copy.copy_from_slice(token);
        let (nonce, sealed) = copy.split_at_mut_checked(NONCE_LEN)?;
        let nonce = Nonce::try_assume_unique_for_key(nonce).ok()?;
        let plain = self.key.open_in_place(nonce, bound_to(from, ours), sealed).ok()?;
        let (time, original) = plain.split_first_chunk()?;
        Some((u64::from_be_bytes(*time), ConnectionId::new(original)?))
    }
}

/// What the token is good for, without being in it.
fn bound_to(from: SocketAddr, ours: &ConnectionId) -> Aad<[u8; 19 + ConnectionId::LONGEST]> {
    let ip = match from.ip() {
        IpAddr::V4(ip) => ip.to_ipv6_mapped(),
        IpAddr::V6(ip) => ip,
    };
    let mut all = [0; 19 + ConnectionId::LONGEST];
    all[..16].copy_from_slice(&ip.octets());
    all[16..18].copy_from_slice(&from.port().to_be_bytes());
    all[18] = ours.len() as u8;
    all[19..][..ours.len()].copy_from_slice(ours);
    Aad::from(all)
}

/// The lower four bits mean nothing in a Retry. All of them are set, as in the example of RFC 9001 appendix A.4.
const RETRY: u8 = 0xff;
/// Known to everybody, RFC 9001 section 5.8: the tag only shows that the Retry answers this Initial, and arrived whole.
const RETRY_KEY: [u8; 16] = [0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e];
const RETRY_NONCE: [u8; NONCE_LEN] = [0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb];

/// Answers an Initial from an address that has to prove itself first. False: nothing was written.
#[must_use]
pub fn write_retry(client_source: &ConnectionId, ours: &ConnectionId, original: &ConnectionId, token: &[u8], out: &mut Vec<u8>) -> bool {
    let start = out.len();
    // The tag also covers the id that the client chose, which stands in front for that and does not leave.
    write_id(original, out);
    out.push(RETRY);
    out.extend_from_slice(&VERSION.to_be_bytes());
    write_id(client_source, out);
    write_id(ours, out);
    out.extend_from_slice(token);
    let Some(tag) = retry_tag(&out[start..]) else {
        out.truncate(start);
        return false;
    };
    out.drain(start..=start + original.len());
    out.extend_from_slice(&tag);
    true
}

fn retry_tag(packet: &[u8]) -> Option<[u8; TAG]> {
    static KEY: LazyLock<Option<LessSafeKey>> = LazyLock::new(|| Some(LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &RETRY_KEY).ok()?)));
    let nonce = Nonce::assume_unique_for_key(RETRY_NONCE);
    let tag = KEY.as_ref()?.seal_in_place_separate_tag(nonce, Aad::from(packet), &mut []).ok()?;
    tag.as_ref().try_into().ok()
}

fn write_id(id: &ConnectionId, out: &mut Vec<u8>) {
    out.push(id.len() as u8);
    out.extend_from_slice(id);
}

/// RFC 9000 section 8.1.
const TIMES: usize = 3;
const MOST_PROVEN: usize = 4;
/// Enough for a client that changes its address several times within one round trip.
const MOST_QUESTIONS: usize = 8;
const MOST_ANSWERS: usize = 16;
/// RFC 9000 section 8.2.4.
const PROBES: u32 = 3;
/// Keeps every sum of times small enough, whatever the round trip was measured to be.
const LONGEST_PROBE: Duration = Duration::from_secs(60);

/// What a step does to the address where the connection sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    No,
    /// Another port, or IPv4 written in the other way. The congestion state can stay, RFC 9000 section 9.4.
    SameHost,
    Elsewhere,
    /// No proven address is left: the connection ends without a word, RFC 9000 section 9.3.2.
    Lost,
}

/// The addresses of one connection. Every datagram that arrives goes through `received`, every one that leaves through `spend`.
pub struct Paths {
    current: SocketAddr,
    /// What may still go to the current address without a proof. Only what comes from an address adds to its budget: what is left
    /// from the handshake, or from another address, must never go to somebody else.
    budget: usize,
    proven: bool,
    /// Most connections never need it.
    more: Option<Box<More>>,
}

#[derive(Default)]
struct More {
    /// The latest one first.
    proven: Vec<SocketAddr>,
    questions: Vec<Question>,
    answers: Vec<(SocketAddr, [u8; 8])>,
    /// Those of other addresses, the newest one last. Whichever is forgotten begins again with nothing.
    budgets: Vec<(SocketAddr, usize)>,
    probe: Duration,
}

struct Question {
    to: SocketAddr,
    data: [u8; 8],
    next: Next,
    until: Instant,
}

/// When a question leaves. `Now` can wait long for its budget, so it is not a time for which a timer could be set.
#[derive(Clone, Copy)]
enum Next {
    Now,
    At(Instant),
    Never,
}

impl Paths {
    /// The first address has no proof either, until the handshake calls `prove`.
    pub fn new(first: SocketAddr) -> Self {
        Self { current: first, budget: 0, proven: false, more: None }
    }

    pub fn current(&self) -> SocketAddr {
        self.current
    }

    pub fn is_proven(&self, address: SocketAddr) -> bool {
        self.proven && is_same(address, self.current)
            || self.more.as_ref().is_some_and(|more| more.proven.iter().any(|&proven| is_same(address, proven)))
    }

    pub fn prove(&mut self, address: SocketAddr) {
        if is_same(address, self.current) {
            self.proven = true;
            if self.more.is_none() {
                return;
            }
        }
        self.more.get_or_insert_default().remember(address);
    }

    /// `bytes` is the whole datagram.
    pub fn received(&mut self, from: SocketAddr, bytes: usize) {
        if self.is_proven(from) {
            return;
        }
        let more = bytes.saturating_mul(TIMES);
        match self.budget_of(from) {
            Some(budget) => *budget = budget.saturating_add(more),
            None => self.more.get_or_insert_default().keep(from, more),
        }
    }

    fn budget_of(&mut self, address: SocketAddr) -> Option<&mut usize> {
        if is_same(address, self.current) {
            return Some(&mut self.budget);
        }
        let mut budgets = self.more.as_mut()?.budgets.iter_mut();
        budgets.find(|budget| is_same(budget.0, address)).map(|budget| &mut budget.1)
    }

    /// The longest datagram that may go there now.
    pub fn room(&self, to: SocketAddr) -> usize {
        if self.is_proven(to) {
            return usize::MAX;
        }
        if is_same(to, self.current) {
            return self.budget;
        }
        let mut budgets = self.more.iter().flat_map(|more| &more.budgets);
        budgets.find(|budget| is_same(budget.0, to)).map_or(0, |budget| budget.1)
    }

    /// Asked before each datagram leaves. False: not all of it fits, nothing is counted, and it must not leave.
    #[must_use]
    pub fn spend(&mut self, to: SocketAddr, bytes: usize) -> bool {
        if self.is_proven(to) {
            return true;
        }
        let Some(budget) = self.budget_of(to) else { return bytes == 0 };
        let rest = budget.checked_sub(bytes);
        *budget = rest.unwrap_or(*budget);
        rest.is_some()
    }

    /// The newest packet that is not a probe came from `to`, RFC 9000 section 9.3.
    pub fn moved(&mut self, to: SocketAddr, now: Instant, probe_timeout: Duration) -> Change {
        if to == self.current {
            return Change::No;
        }
        if is_same(to, self.current) {
            self.current = to;
            return Change::SameHost;
        }
        let known = self.is_proven(to);
        let more = self.more.get_or_insert_default();
        more.probe = probe_timeout.min(LONGEST_PROBE);
        more.questions.retain(|question| question.until > now);
        // Without random bytes there is no question: the client stays where it was, and its next packet tries again.
        if !known && !more.ask(to, now) {
            return Change::No;
        }
        let from = std::mem::replace(&mut self.current, to);
        let budget = std::mem::replace(&mut self.budget, more.take(to));
        if !self.proven {
            more.keep(from, budget);
        }
        if std::mem::replace(&mut self.proven, known) {
            more.remember(from);
            // Somebody may have sent on a packet of a client that is still there. Its answer brings the connection back,
            // RFC 9000 section 9.3.3. One question is enough for all changes in that time.
            if more.question(from).is_none() {
                more.ask(from, now);
            }
        }
        if known {
            more.remember(to);
        }
        change(from, to)
    }

    /// Whether there may be a question or an answer to write.
    pub fn is_ready(&self) -> bool {
        let Some(more) = &self.more else { return false };
        !more.answers.is_empty() || more.questions.iter().any(|question| matches!(question.next, Next::Now))
    }

    /// The next PATH_CHALLENGE and where it goes. `least` is the shortest datagram that can carry it: without room for that
    /// the question waits.
    pub fn challenge_due(&mut self, now: Instant, least: usize) -> Option<(SocketAddr, [u8; 8])> {
        let is_due = |question: &Question| {
            matches!(question.next, Next::Now)
                && (is_same(question.to, self.current) || self.is_proven(question.to))
                && self.room(question.to) >= least
        };
        let at = self.more.as_ref()?.questions.iter().position(is_due)?;
        let more = self.more.as_mut()?;
        let question = more.questions.get_mut(at)?;
        // Only the address in use is worth a second question, in case the first one got lost.
        let again = !self.proven && is_same(question.to, self.current);
        question.next = if again { Next::At(now + more.probe) } else { Next::Never };
        Some((question.to, question.data))
    }

    /// A PATH_RESPONSE proves the address to which its question went, and may come from any other, RFC 9000 section 8.2.3.
    /// False is no error: an answer can come twice, or too late.
    pub fn answered(&mut self, data: [u8; 8]) -> bool {
        let Some(more) = &mut self.more else { return false };
        let Some(at) = more.questions.iter().position(|question| question.data == data) else { return false };
        let to = more.questions[at].to;
        // A question to a proven address stays on the list until its time is over, so that it is not asked again before.
        if !self.is_proven(to) {
            if let Some(more) = &mut self.more {
                more.questions.remove(at);
            }
            self.prove(to);
        }
        true
    }

    /// When `on_timeout` has something to do.
    pub fn timeout(&self) -> Option<Instant> {
        if self.proven {
            return None;
        }
        let more = self.more.as_ref()?;
        let question = more.questions.get(more.question(self.current)?)?;
        match question.next {
            Next::At(at) => Some(at.min(question.until)),
            Next::Now | Next::Never => Some(question.until),
        }
    }

    /// An address without an answer is given up, and the connection goes back to the last proven one.
    pub fn on_timeout(&mut self, now: Instant) -> Change {
        let Some(more) = self.more.as_mut().filter(|_| !self.proven) else { return Change::No };
        let Some(at) = more.question(self.current) else { return Change::No };
        let question = &mut more.questions[at];
        if question.until > now {
            if matches!(question.next, Next::At(at) if at <= now) {
                question.next = Next::Now;
            }
            return Change::No;
        }
        let Some(&back) = more.proven.first() else { return Change::Lost };
        more.questions.remove(at);
        (self.proven, self.budget) = (true, 0);
        change(std::mem::replace(&mut self.current, back), back)
    }

    /// The data of a PATH_CHALLENGE that came from `to`. Its answer goes there and nowhere else, RFC 9000 section 8.2.2.
    pub fn answer_later(&mut self, to: SocketAddr, data: [u8; 8]) {
        let answers = &mut self.more.get_or_insert_default().answers;
        if let Some(answer) = answers.iter_mut().find(|answer| is_same(answer.0, to)) {
            *answer = (to, data);
            return;
        }
        if answers.len() == MOST_ANSWERS {
            answers.remove(0);
        }
        answers.push((to, data));
    }

    /// The next PATH_RESPONSE and where it goes. `least` is the same as in `challenge_due`.
    pub fn next_answer(&mut self, least: usize) -> Option<(SocketAddr, [u8; 8])> {
        let at = self.more.as_ref()?.answers.iter().position(|answer| self.room(answer.0) >= least)?;
        Some(self.more.as_mut()?.answers.remove(at))
    }
}

impl More {
    fn remember(&mut self, address: SocketAddr) {
        self.proven.retain(|&proven| !is_same(proven, address));
        self.proven.insert(0, address);
        self.proven.truncate(MOST_PROVEN);
    }

    fn keep(&mut self, address: SocketAddr, budget: usize) {
        if self.budgets.len() == MOST_ANSWERS {
            self.budgets.remove(0);
        }
        self.budgets.push((address, budget));
    }

    fn take(&mut self, address: SocketAddr) -> usize {
        let at = self.budgets.iter().position(|budget| is_same(budget.0, address));
        at.map_or(0, |at| self.budgets.remove(at).1)
    }

    fn question(&self, to: SocketAddr) -> Option<usize> {
        self.questions.iter().position(|question| is_same(question.to, to))
    }

    /// The newest question is the last one, so a full list never loses that of the address in use. False: no random bytes.
    fn ask(&mut self, to: SocketAddr, now: Instant) -> bool {
        let until = now + self.probe * PROBES;
        if let Some(at) = self.question(to) {
            let mut question = self.questions.remove(at);
            question.until = until;
            if matches!(question.next, Next::Never) {
                question.next = Next::Now;
            }
            self.questions.push(question);
            return true;
        }
        let mut data = [0; 8];
        if rand::fill(&mut data).is_err() {
            return false;
        }
        if self.questions.len() == MOST_QUESTIONS {
            self.questions.remove(0);
        }
        self.questions.push(Question { to, data, next: Next::Now, until });
        true
    }
}

fn change(from: SocketAddr, to: SocketAddr) -> Change {
    if is_same_host(from, to) { Change::SameHost } else { Change::Elsewhere }
}

fn is_same(one: SocketAddr, other: SocketAddr) -> bool {
    one.port() == other.port() && is_same_host(one, other)
}

/// A socket for both families writes IPv4 as ::ffff:192.0.2.1.
fn is_same_host(one: SocketAddr, other: SocketAddr) -> bool {
    one.ip().to_canonical() == other.ip().to_canonical()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::varint::random::Random;
    use std::collections::HashSet;

    /// The shortest datagram with a PATH_CHALLENGE or PATH_RESPONSE.
    const LEAST: usize = 40;
    const PROBE: Duration = Duration::from_millis(10);

    fn address(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    fn numbered(number: u16) -> SocketAddr {
        SocketAddr::from(([10, 0, (number >> 8) as u8, number as u8], 4433))
    }

    fn id(bytes: &[u8]) -> ConnectionId {
        ConnectionId::new(bytes).unwrap()
    }

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap()).collect()
    }

    fn proven(first: SocketAddr) -> Paths {
        let mut paths = Paths::new(first);
        paths.prove(first);
        paths
    }

    /// Sends datagrams of up to 1,200 bytes there, as many as may leave.
    fn flood(paths: &mut Paths, to: SocketAddr) -> usize {
        let mut sent = 0;
        while !paths.is_proven(to) && paths.room(to) > 0 {
            let size = paths.room(to).min(1200);
            assert!(paths.spend(to, size));
            sent += size;
        }
        sent
    }

    #[test]
    fn retry_as_in_the_rfc() {
        let mut out = b"before".to_vec();
        let (original, ours) = (id(&hex("8394c8f03e515708")), id(&hex("f067a5502a4262b5")));
        assert!(write_retry(&id(&[]), &ours, &original, b"token", &mut out));
        assert_eq!(out[..6], *b"before");
        assert_eq!(out[6..], hex("ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba"));
    }

    #[test]
    fn a_token_gives_the_first_id_back() {
        let tokens = Tokens::new(&[7; 32]).unwrap();
        let from = address("192.0.2.1:5000");
        for size in 0..=ConnectionId::LONGEST {
            let (original, ours) = (id(&vec![3; size]), id(&vec![4; ConnectionId::LONGEST - size]));
            let token = tokens.seal(1000, from, &original, &ours).unwrap();
            assert_eq!(tokens.open(1000, from, &ours, &token), Proof::Good(original));
            assert_eq!(tokens.open(1000, address("[::ffff:192.0.2.1]:5000"), &ours, &token), Proof::Good(original));
            assert_ne!(tokens.seal(1000, from, &original, &ours).unwrap(), token);
        }
    }

    /// Cases 12 and 16.
    #[test]
    fn a_token_holds_for_one_address_one_id_and_15_seconds() {
        let tokens = Tokens::new(&[7; 32]).unwrap();
        let (from, original, ours) = (address("192.0.2.1:5000"), id(b"original"), id(b"ours"));
        let token = tokens.seal(1000, from, &original, &ours).unwrap();
        let open = |now, from: &str, ours: &[u8]| tokens.open(now, address(from), &id(ours), &token);
        for (now, good) in [(0, false), (998, false), (999, true), (1015, true), (1016, false), (u64::MAX, false)] {
            assert_eq!(open(now, "192.0.2.1:5000", b"ours"), if good { Proof::Good(original) } else { Proof::Late }, "{now}");
        }
        assert_eq!(open(1000, "192.0.2.1:5001", b"ours"), Proof::None);
        assert_eq!(open(1000, "192.0.2.2:5000", b"ours"), Proof::None);
        assert_eq!(open(1000, "[2001:db8::1]:5000", b"ours"), Proof::None);
        for other in [&b"ourS"[..], b"our", b"ours\0", b""] {
            assert_eq!(open(1000, "192.0.2.1:5000", other), Proof::None);
        }
        assert!(Tokens::new(&[8; 32]).unwrap().open(1000, from, &ours, &token) == Proof::None);
    }

    #[test]
    fn no_other_bytes_are_a_token() {
        let tokens = Tokens::new(&[7; 32]).unwrap();
        let (from, ours) = (address("[2001:db8::1]:5000"), id(b"ours"));
        let token = tokens.seal(1000, from, &id(b"original"), &ours).unwrap();
        for bit in 0..token.len() * 8 {
            let mut changed = token.clone();
            changed[bit / 8] ^= 1 << (bit % 8);
            assert_eq!(tokens.open(1000, from, &ours, &changed), Proof::None);
        }
        for size in 0..token.len() {
            assert_eq!(tokens.open(1000, from, &ours, &token[..size]), Proof::None);
        }
        let mut random = Random(1);
        for _ in 0..2000 {
            assert_eq!(tokens.open(1000, from, &ours, &random.bytes(100)), Proof::None);
        }
        assert_eq!(tokens.open(1000, from, &ours, &[0; 65_000]), Proof::None);
    }

    /// Case 1.
    #[test]
    fn answers_to_strangers_stay_within_three_times() {
        for strangers in [1, 200] {
            let mut paths = proven(numbered(0));
            let (mut came, mut sent) = (0, 0);
            for turn in 0..200 {
                let from = numbered(1 + turn % strangers);
                paths.received(from, 40);
                came += 40;
                paths.answer_later(from, [turn as u8; 8]);
                while let Some((to, data)) = paths.next_answer(LEAST) {
                    assert_eq!((to, data), (from, [turn as u8; 8]));
                    let size = paths.room(to).min(1200);
                    assert!(paths.spend(to, size));
                    sent += size;
                }
                assert!(sent <= 3 * came);
            }
            assert_eq!(sent, 3 * came);
        }
    }

    /// Case 2.
    #[test]
    fn forged_addresses_in_turns_get_no_new_budget() {
        let now = Instant::now();
        let mut paths = proven(numbered(0));
        let (mut came, mut sent) = (0, 0);
        for turn in 0..1000 {
            let from = numbered(1 + turn % 2);
            paths.received(from, 50);
            came += 50;
            assert_eq!(paths.moved(from, now, PROBE), Change::Elsewhere);
            while let Some((to, _)) = paths.challenge_due(now, LEAST) {
                if !paths.is_proven(to) {
                    assert!(paths.spend(to, LEAST));
                    sent += LEAST;
                }
            }
            sent += flood(&mut paths, from);
            assert!(sent <= 3 * came);
        }
        assert_eq!(sent, 3 * came);
    }

    /// Case 3.
    #[test]
    fn a_datagram_leaves_whole_or_not_at_all() {
        let first = numbered(0);
        let mut paths = Paths::new(first);
        assert_eq!(paths.room(first), 0);
        assert!(!paths.spend(first, 1));
        paths.received(first, 10);
        assert!(!paths.spend(first, 31));
        assert!(paths.spend(first, 29));
        assert_eq!(paths.room(first), 1);
        assert!(!paths.spend(first, 2));
        assert!(paths.spend(first, 1));
        paths.prove(first);
        assert_eq!(paths.room(first), usize::MAX);
        assert!(paths.spend(first, usize::MAX));
        assert_eq!(paths.room(numbered(1)), 0);
    }

    /// Case 5.
    #[test]
    fn the_address_before_is_asked_once_for_many_changes() {
        let mut now = Instant::now();
        let (home, forged) = (numbered(0), numbered(1));
        let mut paths = proven(home);
        let mut asked = 0;
        for _ in 0..100 {
            paths.received(forged, 1200);
            paths.moved(forged, now, PROBE);
            while let Some((to, data)) = paths.challenge_due(now, LEAST) {
                if to == home {
                    asked += 1;
                    assert!(paths.answered(data));
                }
            }
            assert_eq!(paths.moved(home, now, PROBE), Change::Elsewhere);
            assert_eq!(paths.challenge_due(now, LEAST), None);
            now += PROBE * 3 / 100;
        }
        assert_eq!(asked, 1);
        paths.moved(forged, now + PROBE, PROBE);
        assert!(std::iter::from_fn(|| paths.challenge_due(now, LEAST)).any(|(to, _)| to == home));
    }

    /// Case 6.
    #[test]
    fn an_honest_client_may_move_as_often_as_it_likes() {
        let now = Instant::now();
        let mut paths = proven(numbered(0));
        for number in 1..=100 {
            let (before, to) = (paths.current(), numbered(number));
            paths.received(to, 60);
            assert_eq!(paths.moved(to, now, PROBE), Change::Elsewhere);
            assert!(!paths.is_proven(to));
            let (asked, data) = paths.challenge_due(now, LEAST).unwrap();
            assert_eq!(asked, to);
            assert!(paths.spend(to, LEAST));
            assert_eq!(paths.challenge_due(now, LEAST).unwrap().0, before);
            assert_eq!(paths.challenge_due(now, LEAST), None);
            assert!(paths.answered(data));
            assert_eq!((paths.room(to), paths.timeout()), (usize::MAX, None));
        }
        assert_eq!(paths.moved(numbered(98), now, PROBE), Change::Elsewhere);
        assert!(paths.is_proven(numbered(98)));
        assert!(!paths.is_proven(numbered(96)));
    }

    /// Case 6: the next address answers for the one before it.
    #[test]
    fn changes_faster_than_a_round_trip() {
        let now = Instant::now();
        let mut paths = proven(numbered(0));
        let mut questions = Vec::new();
        for number in 1..=5 {
            paths.received(numbered(number), 60);
            paths.moved(numbered(number), now, PROBE);
            questions.extend(std::iter::from_fn(|| paths.challenge_due(now, LEAST)).filter(|(to, _)| *to != numbered(0)));
        }
        assert_eq!(questions.len(), 5);
        for (to, data) in questions {
            assert!(!paths.is_proven(to));
            assert!(paths.answered(data));
            assert!(paths.is_proven(to));
            assert!(!paths.answered(data));
        }
    }

    /// Case 6.
    #[test]
    fn a_long_question_gets_a_long_answer() {
        let mut paths = proven(numbered(0));
        paths.received(numbered(1), 1200);
        paths.answer_later(numbered(1), [5; 8]);
        assert_eq!(paths.next_answer(1200), Some((numbered(1), [5; 8])));
        assert!(paths.spend(numbered(1), 1200));
    }

    /// Case 6: NAT.
    #[test]
    fn a_new_port_is_the_same_host() {
        let now = Instant::now();
        let mut paths = proven(address("192.0.2.1:5000"));
        assert_eq!(paths.moved(address("192.0.2.1:5000"), now, PROBE), Change::No);
        let mapped = address("[::ffff:192.0.2.1]:5000");
        assert_eq!(paths.moved(mapped, now, PROBE), Change::SameHost);
        assert_eq!(paths.current(), mapped);
        assert!(paths.is_proven(mapped) && paths.more.is_none());
        assert_eq!(paths.moved(address("192.0.2.1:5001"), now, PROBE), Change::SameHost);
        assert!(!paths.is_proven(paths.current()));
        assert_eq!(paths.moved(address("192.0.2.2:5001"), now, PROBE), Change::Elsewhere);
    }

    #[test]
    fn without_an_answer_it_goes_back() {
        let start = Instant::now();
        let mut paths = proven(numbered(0));
        assert_eq!(paths.timeout(), None);
        paths.moved(numbered(1), start, PROBE);
        // No budget yet: the question waits, and no timer goes off for it all the time.
        assert_eq!(paths.challenge_due(start, LEAST).unwrap().0, numbered(0));
        assert_eq!(paths.challenge_due(start, LEAST), None);
        assert_eq!(paths.timeout(), Some(start + 3 * PROBE));
        paths.received(numbered(1), 1200);
        let first = paths.challenge_due(start, LEAST).unwrap();
        for round in 1..3 {
            let now = start + round * PROBE;
            assert_eq!(paths.timeout(), Some(now));
            assert_eq!(paths.challenge_due(now, LEAST), None);
            assert_eq!(paths.on_timeout(now), Change::No);
            assert_eq!(paths.challenge_due(now, LEAST), Some(first));
        }
        assert_eq!(paths.timeout(), Some(start + 3 * PROBE));
        assert_eq!(paths.on_timeout(start + 3 * PROBE), Change::Elsewhere);
        assert_eq!((paths.current(), paths.timeout()), (numbered(0), None));
        assert!(paths.is_proven(numbered(0)) && !paths.answered(first.1));
    }

    #[test]
    fn without_any_proven_address_it_is_lost() {
        let now = Instant::now();
        let mut paths = Paths::new(numbered(0));
        assert_eq!((paths.timeout(), paths.on_timeout(now)), (None, Change::No));
        paths.moved(numbered(1), now, Duration::MAX);
        assert_eq!(paths.on_timeout(paths.timeout().unwrap()), Change::Lost);
    }

    #[test]
    fn sixteen_answers_wait_and_the_newest_counts() {
        let mut paths = proven(numbered(0));
        for number in 1..=20 {
            paths.answer_later(numbered(number), [0; 8]);
            paths.answer_later(numbered(number), [number as u8; 8]);
        }
        paths.answer_later(numbered(0), [100; 8]);
        // The one to the proven address does not wait behind those without a budget.
        assert_eq!(paths.next_answer(LEAST), Some((numbered(0), [100; 8])));
        assert_eq!(paths.next_answer(LEAST), None);
        (1..=20).for_each(|number| paths.received(numbered(number), 40));
        let answers: Vec<_> = std::iter::from_fn(|| paths.next_answer(LEAST)).collect();
        assert_eq!(answers, (6..=20).map(|number| (numbered(number), [number as u8; 8])).collect::<Vec<_>>());
    }

    #[test]
    fn a_connection_that_never_moves_stays_small() {
        assert!(size_of::<Paths>() <= 100);
        let mut paths = proven(numbered(0));
        paths.received(numbered(0), 1200);
        assert!(paths.spend(numbered(0), 1200) && paths.more.is_none());
    }

    #[test]
    fn never_more_than_three_times_whatever_happens() {
        for seed in 1..=20 {
            let mut random = Random(seed);
            let mut now = Instant::now();
            let mut paths = Paths::new(numbered(0));
            let (mut came, mut sent) = ([0; 12], [0; 12]);
            let mut ever_proven = HashSet::new();
            // In the order they were asked: their data is random, and a seed has to lead to the same steps every time.
            let mut questions: Vec<([u8; 8], SocketAddr)> = Vec::new();
            for _ in 0..5000 {
                let number = random.below(12) as usize;
                let one = numbered(number as u16);
                let size = random.below(1500) as usize;
                match random.below(9) {
                    0 | 1 => {
                        came[number] += if paths.is_proven(one) { 0 } else { size };
                        paths.received(one, size);
                        assert!(paths.room(one) >= 3 * size);
                    }
                    2 | 3 => {
                        let fits = paths.room(one) >= size;
                        assert_eq!(paths.spend(one, size), fits);
                        sent[number] += if fits && !paths.is_proven(one) { size } else { 0 };
                    }
                    4 => {
                        let before = paths.current();
                        assert_eq!(paths.moved(one, now, PROBE) == Change::No, one == before);
                        assert_eq!(paths.current(), one);
                    }
                    5 => {
                        if let Some((to, data)) = paths.challenge_due(now, LEAST) {
                            assert!(paths.room(to) >= LEAST);
                            match questions.iter().find(|question| question.0 == data) {
                                Some(question) => assert_eq!(question.1, to),
                                None => questions.push((data, to)),
                            }
                        }
                    }
                    6 => {
                        let pick = random.below(questions.len() as u64 + 1) as usize;
                        let (data, to) = questions.get(pick).copied().unwrap_or(([0; 8], one));
                        if paths.answered(data) {
                            assert!(pick < questions.len() && paths.is_proven(to));
                            ever_proven.insert(to);
                        }
                    }
                    7 => {
                        now += Duration::from_millis(random.below(20));
                        if paths.on_timeout(now) == Change::Elsewhere {
                            assert!(paths.is_proven(paths.current()));
                        }
                        assert!(paths.timeout().is_none_or(|at| at > now || ever_proven.is_empty()));
                    }
                    _ => {
                        paths.answer_later(one, [size as u8; 8]);
                        if random.chance() && paths.next_answer(LEAST).is_some_and(|(to, _)| paths.room(to) < LEAST) {
                            panic!("no room");
                        }
                    }
                }
                assert!(sent.iter().zip(came).all(|(sent, came)| *sent <= 3 * came));
                assert!((0..12).map(numbered).all(|one| !paths.is_proven(one) || ever_proven.contains(&one)));
                if let Some(more) = &paths.more {
                    assert!(
                        more.proven.len() <= MOST_PROVEN && more.questions.len() <= MOST_QUESTIONS && more.answers.len() <= MOST_ANSWERS
                    );
                    let asks = more.question(paths.current()).is_some();
                    assert!(paths.proven || asks || ever_proven.is_empty());
                }
            }
            assert!(ever_proven.len() > 4 && sent.iter().sum::<usize>() > 0);
        }
    }
}
