//! Finds the connection of each datagram, and answers those that belong to none: RFC 9000 sections 5.2, 6, 8.1 and 10.3.
use crate::address::{self, Proof, Tokens};
use crate::connection::{Connection, Settings, Start};
use crate::error::Error;
use crate::frame;
use crate::ids::{SIZE, Token};
use crate::keys::{Keys, TAG, Written};
use crate::packet::{self, ConnectionId, Head, Kind};
use crate::search::SMALLEST;
use aws_lc_rs::{hmac, rand};
use handshake::Sites;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Instant, SystemTime};

/// Below this a client could not tell our packet from a reset, RFC 9000 section 10.3.
const SHORTEST_RESET: usize = 21;
/// A reset looks like a short packet with little in it.
const LONGEST_RESET: usize = 42;
/// RFC 9000 section 7.2.
const SHORTEST_FIRST: usize = 8;

/// Makes the ids that we give out. What they say is up to the server.
pub trait Ids {
    fn make(&mut self) -> [u8; SIZE];

    /// Whether it may have come from here. Whoever uses another one gets no answer.
    fn is_ours(&self, id: &[u8; SIZE]) -> bool;
}

/// A client that says hello.
#[derive(Clone, Debug)]
pub struct Incoming {
    from: SocketAddr,
    destination: ConnectionId,
    source: ConnectionId,
    /// The id from before our Retry, when the client comes with its token.
    original: Option<ConnectionId>,
}

impl Incoming {
    pub fn from(&self) -> SocketAddr {
        self.from
    }

    pub fn is_proven(&self) -> bool {
        self.original.is_some()
    }
}

/// Whose datagram it is.
#[derive(Debug)]
pub enum Arrived {
    /// `Connection::receive` takes it, and `Endpoint::settle` comes after that.
    At(usize),
    New(Incoming),
    /// The answer is in the buffer.
    Answered,
    Nobody,
}

pub struct Endpoint<I> {
    maker: I,
    settings: Settings,
    sites: Arc<dyn Sites>,
    ours: HashMap<[u8; SIZE], usize>,
    /// The ids that clients have made up, until they know ours.
    first: HashMap<ConnectionId, usize>,
    tokens: Tokens,
    resets: hmac::Key,
}

impl<I: Ids> Endpoint<I> {
    /// `secret` is the same in all processes that serve this door, and another one for each door: a reset ends the connection that has
    /// the id, so nobody may get one from the door next to it. None: the system has no keys for us.
    pub fn new(secret: &[u8; 32], maker: I, settings: Settings, sites: Arc<dyn Sites>) -> Option<Self> {
        let key = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, secret), b"reset");
        let resets = hmac::Key::new(hmac::HMAC_SHA256, key.as_ref());
        let tokens = Tokens::new(secret)?;
        Some(Self { maker, settings, sites, ours: HashMap::new(), first: HashMap::new(), tokens, resets })
    }

    /// For connections that begin from now on.
    pub fn set(&mut self, settings: Settings, sites: Arc<dyn Sites>) {
        (self.settings, self.sites) = (settings, sites);
    }

    /// The connection of a datagram that is not part of a handshake.
    pub fn open(&self, datagram: &[u8]) -> Option<usize> {
        self.ours.get(datagram.get(1..1 + SIZE)?.first_chunk()?).copied()
    }

    pub fn find(&self, from: SocketAddr, datagram: &[u8], answer: &mut Vec<u8>) -> Arrived {
        answer.clear();
        let head = packet::read(datagram, 0, SIZE);
        let packet = match head {
            Some(Head::Protected(packet)) => packet,
            Some(Head::Other { destination, source, .. }) if datagram.len() >= SMALLEST.into() => {
                packet::write_version_negotiation(&datagram[source], &datagram[destination], random() as u32, answer);
                return Arrived::Answered;
            }
            _ => return Arrived::Nobody,
        };
        let id = packet.destination;
        let ours = id.first_chunk().filter(|_| id.len() == SIZE);
        if let Some(&number) = ours.and_then(|id| self.ours.get(id)).or_else(|| self.first.get(&id)) {
            return Arrived::At(number);
        }
        match packet.kind {
            Kind::Initial if datagram.len() >= SMALLEST.into() && id.len() >= SHORTEST_FIRST => {
                let original = match self.tokens.open(clock(), from, &id, &datagram[packet.token]) {
                    Proof::Good(original) => Some(original),
                    Proof::None => None,
                    // It would wait in vain for anything else, RFC 9000 section 8.1.2.
                    Proof::Late if write_close(&packet.source, &id, &id, Error::InvalidToken, answer) => return Arrived::Answered,
                    Proof::Late => return Arrived::Nobody,
                };
                Arrived::New(Incoming { from, destination: id, source: packet.source, original })
            }
            Kind::Short if ours.is_some_and(|id| self.maker.is_ours(id)) && self.write_reset(&id, datagram.len(), answer) => {
                Arrived::Answered
            }
            _ => Arrived::Nobody,
        }
    }

    /// The client hears that its connection is gone. The answer is always shorter than what came, so that two servers can never keep
    /// each other busy.
    fn write_reset(&self, id: &ConnectionId, came: usize, answer: &mut Vec<u8>) -> bool {
        let size = came.saturating_sub(1).min(LONGEST_RESET);
        if size < SHORTEST_RESET {
            return false;
        }
        answer.resize(size - size_of::<Token>(), 0);
        if rand::fill(answer).is_err() {
            return false;
        }
        answer[0] = answer[0] & 0x3f | 0x40;
        answer.extend_from_slice(&self.token(id));
        true
    }

    /// Only we can make it, and the client gets it together with the id.
    fn token(&self, id: &ConnectionId) -> Token {
        let mut token = Token::default();
        token.copy_from_slice(&hmac::sign(&self.resets, id).as_ref()[..size_of::<Token>()]);
        token
    }

    /// Asks the client to come again with a token, which shows that the address is its own. False: there is no answer.
    pub fn retry(&mut self, incoming: &Incoming, answer: &mut Vec<u8>) -> bool {
        answer.clear();
        let Some(ours) = ConnectionId::new(&self.maker.make()) else { return false };
        let Some(token) = self.tokens.seal(clock(), incoming.from, &incoming.destination, &ours) else { return false };
        address::write_retry(&incoming.source, &ours, &incoming.destination, &token, answer)
    }

    /// Tells the client at once that there is no place for it.
    pub fn refuse(&mut self, incoming: &Incoming, answer: &mut Vec<u8>) -> bool {
        answer.clear();
        let Some(ours) = ConnectionId::new(&self.maker.make()) else { return false };
        write_close(&incoming.source, &ours, &incoming.destination, Error::ConnectionRefused, answer)
    }

    /// Begins a connection, which `find` calls `number` from here on. None: the datagram was not real, and nothing remains of it.
    pub fn accept(
        &mut self,
        incoming: Incoming,
        number: usize,
        now: Instant,
        local: Option<IpAddr>,
        ecn: Option<u8>,
        datagram: &mut [u8],
    ) -> Option<Connection> {
        let Incoming { from, destination, source, original } = incoming;
        let ours = self.make_id(number)?;
        let start = Start {
            now,
            from,
            original: original.unwrap_or(destination),
            retry: original.map(|_| destination),
            ours,
            theirs: source,
            token: self.token(&ours),
            random: random(),
            clock: clock(),
        };
        let mut connection = Connection::new(start, &self.settings, self.sites.clone());
        connection.receive(now, from, local, ecn, datagram);
        if !connection.has_heard() {
            self.forget(&mut connection);
            return None;
        }
        self.first.insert(destination, number);
        self.settle(number, &mut connection);
        Some(connection)
    }

    /// A new id that leads to this connection.
    fn make_id(&mut self, number: usize) -> Option<ConnectionId> {
        // Two equal ones among some thousand are rare, and three times in a row never happen by chance.
        let id = (0..3).map(|_| self.maker.make()).find(|id| !self.ours.contains_key(id))?;
        self.ours.insert(id, number);
        ConnectionId::new(&id)
    }

    /// Gives the client the ids that it may have, and forgets those that it has retired. After each `receive`.
    pub fn settle(&mut self, number: usize, connection: &mut Connection) {
        // After a handshake that failed, what the client still sends with it must not begin another one.
        if connection.is_open()
            && !connection.is_shaking()
            && let Some(first) = connection.take_first()
        {
            self.first.remove(&first);
        }
        while let Some(id) = connection.ids().take_gone() {
            self.remove(&id);
        }
        if !connection.is_open() || connection.is_shaking() {
            return;
        }
        for _ in 0..connection.ids().wanted() {
            let Some(id) = self.make_id(number) else { return };
            let token = self.token(&id);
            connection.ids().give(id, token);
        }
    }

    /// The connection is over, and its number can belong to another one.
    pub fn forget(&mut self, connection: &mut Connection) {
        if let Some(first) = connection.take_first() {
            self.first.remove(&first);
        }
        for id in connection.ids().ours() {
            self.ours.remove(&id[..]);
        }
        while let Some(id) = connection.ids().take_gone() {
            self.remove(&id);
        }
    }

    fn remove(&mut self, id: &ConnectionId) {
        self.ours.remove(&id[..]);
    }

    /// How many ids lead to a connection.
    pub fn known(&self) -> usize {
        self.ours.len() + self.first.len()
    }
}

/// All that a client hears of a connection that never begins. `first` is the id to which it has written.
fn write_close(client: &ConnectionId, ours: &ConnectionId, first: &ConnectionId, error: Error, answer: &mut Vec<u8>) -> bool {
    let at = packet::write_initial(client, ours, 0, 1, answer);
    frame::write_close(error as u64, Some(0), &[], 18, answer);
    packet::fill_length(at, TAG, answer);
    answer.resize(answer.len() + TAG, 0);
    let written = Written { packet: 0..answer.len(), at, size: 1, number: 0 };
    Keys::initial(first).protect(answer, &[written]).is_ok()
}

/// 0 when the system has no random numbers. Then there are no keys either, and no connection comes about.
fn random() -> u64 {
    let mut bytes = [0; 8];
    let _ = rand::fill(&mut bytes);
    u64::from_ne_bytes(bytes)
}

/// Seconds since 1970.
fn clock() -> u64 {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |time| time.as_secs())
}
