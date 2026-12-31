//! The ids of a connection, RFC 9000 sections 5.1, 19.15 and 19.16: ours, by which its packets find it, and those of the client,
//! which it wants to see in the packets that it gets.
use crate::Error;
use crate::frame::Frame;
use crate::items::{Item, Items};
use crate::packet::ConnectionId;
use aws_lc_rs::constant_time::verify_slices_are_equal;

/// How many of ours a client has: one in use, and one for each of the next two changes of its network.
const OURS: u64 = 3;
/// How many of the client's we keep, as the transport parameter tells it.
pub const THEIRS: usize = 3;
/// So many may wait until the client knows that they are retired. One that never says so could make us remember them without end.
const MOST_RETIRED: usize = 16;
/// NEW_CONNECTION_ID with the longest numbers and an id of 20 bytes.
const LARGEST_FRAME: usize = 1 + 8 + 8 + 1 + 20 + 16;

pub type Token = [u8; 16];
/// The length of all ids that we give out. A short head does not say how long its id is.
pub const SIZE: usize = 12;

#[derive(Debug)]
struct New {
    sequence: u64,
    id: ConnectionId,
    token: Token,
    is_due: bool,
}

#[derive(Debug)]
struct Theirs {
    sequence: u64,
    id: ConnectionId,
    token: Option<Token>,
}

#[derive(Debug)]
pub struct Ids {
    ours: Vec<(u64, ConnectionId)>,
    /// Those that the client may not know yet.
    new: Vec<New>,
    /// The number of the next one of ours.
    next: u64,
    most: u64,
    /// Retired by the client, for the endpoint to forget.
    gone: Vec<ConnectionId>,
    /// In use. All with a lower number are retired.
    theirs: Theirs,
    /// The lowest number first.
    spare: Vec<Theirs>,
    /// The client may not know yet that these are retired, and whether it has to be told.
    retired: Vec<(u64, bool)>,
}

impl Ids {
    pub fn new(ours: ConnectionId, theirs: ConnectionId) -> Self {
        Self {
            ours: vec![(0, ours)],
            new: Vec::new(),
            next: 1,
            most: 1,
            gone: Vec::new(),
            theirs: Theirs { sequence: 0, id: theirs, token: None },
            spare: Vec::new(),
            retired: Vec::new(),
        }
    }

    /// The transport parameter active_connection_id_limit.
    pub fn set_client(&mut self, most: u64) {
        self.most = most.min(OURS);
    }

    /// The id for the head of our packets.
    pub fn current(&self) -> &ConnectionId {
        &self.theirs.id
    }

    pub fn ours(&self) -> impl Iterator<Item = &ConnectionId> {
        self.ours.iter().map(|(_, id)| id)
    }

    /// How many more the client should have.
    pub fn wanted(&self) -> usize {
        self.most.saturating_sub(self.ours.len() as u64) as usize
    }

    pub fn give(&mut self, id: ConnectionId, token: Token) {
        self.ours.push((self.next, id));
        self.new.push(New { sequence: self.next, id, token, is_due: true });
        self.next += 1;
    }

    /// One that has no meaning any more.
    pub fn take_gone(&mut self) -> Option<ConnectionId> {
        self.gone.pop()
    }

    /// NEW_CONNECTION_ID
    pub fn on_new(&mut self, sequence: u64, retire_prior_to: u64, id: ConnectionId, token: Token) -> Result<(), Error> {
        let mut known = std::iter::once(&self.theirs).chain(&self.spare);
        // A client without an id cannot begin to have one.
        if self.theirs.id.is_empty() || known.any(|known| (known.sequence == sequence) != (known.id == id)) {
            return Err(Error::ProtocolViolation);
        }
        if sequence < self.theirs.sequence {
            return self.retire(sequence);
        }
        if sequence != self.theirs.sequence {
            let at = self.spare.partition_point(|spare| spare.sequence < sequence);
            if self.spare.get(at).is_none_or(|spare| spare.sequence != sequence) {
                self.spare.insert(at, Theirs { sequence, id, token: Some(token) });
            }
        }
        while self.theirs.sequence < retire_prior_to && self.switch()? {}
        if self.spare.len() >= THEIRS { Err(Error::ConnectionIdLimit) } else { Ok(()) }
    }

    /// Takes the next id of the client, so that nobody can tell from the ids that it was at the other address before. False: there
    /// is none, and this one stays, RFC 9000 section 9.5.
    pub fn switch(&mut self) -> Result<bool, Error> {
        if self.spare.is_empty() {
            return Ok(false);
        }
        let before = std::mem::replace(&mut self.theirs, self.spare.remove(0));
        self.retire(before.sequence).map(|()| true)
    }

    fn retire(&mut self, sequence: u64) -> Result<(), Error> {
        if self.retired.iter().all(|(retired, _)| *retired != sequence) {
            if self.retired.len() == MOST_RETIRED {
                return Err(Error::ConnectionIdLimit);
            }
            self.retired.push((sequence, true));
        }
        Ok(())
    }

    /// RETIRE_CONNECTION_ID, in a packet that came with the id `used`.
    pub fn on_retire(&mut self, sequence: u64, used: &ConnectionId) -> Result<(), Error> {
        if sequence >= self.next {
            return Err(Error::ProtocolViolation);
        }
        let Some(at) = self.ours.iter().position(|(ours, _)| *ours == sequence) else { return Ok(()) };
        if self.ours[at].1 == *used {
            return Err(Error::ProtocolViolation);
        }
        self.gone.push(self.ours.remove(at).1);
        self.new.retain(|new| new.sequence != sequence);
        Ok(())
    }

    /// Whether a datagram that nobody could read ends with a token of the client: it has forgotten the connection, RFC 9000
    /// section 10.3.1. How long that takes does not say how much of a guess was right.
    pub fn is_reset(&self, token: &[u8]) -> bool {
        let tokens = std::iter::once(&self.theirs).chain(&self.spare).filter_map(|theirs| theirs.token.as_ref());
        tokens.fold(false, |is_reset, known| is_reset | verify_slices_are_equal(known, token).is_ok())
    }

    pub fn is_ready(&self) -> bool {
        self.new.iter().any(|new| new.is_due) || self.retired.iter().any(|(_, is_due)| *is_due)
    }

    pub fn write_frames(&mut self, end: usize, out: &mut Vec<u8>, items: &mut Items) {
        for new in self.new.iter_mut().filter(|new| new.is_due) {
            if out.len() + LARGEST_FRAME > end {
                return;
            }
            new.is_due = false;
            Frame::NewConnectionId { sequence: new.sequence, retire_prior_to: 0, id: new.id, reset_token: new.token }.write(out);
            items.push(Item::NewId(new.sequence));
        }
        for (sequence, is_due) in self.retired.iter_mut().filter(|(_, is_due)| *is_due) {
            if out.len() + LARGEST_FRAME > end {
                return;
            }
            *is_due = false;
            Frame::RetireConnectionId { sequence: *sequence }.write(out);
            items.push(Item::Retired(*sequence));
        }
    }

    pub fn arrived(&mut self, item: Item) {
        match item {
            Item::NewId(sequence) => self.new.retain(|new| new.sequence != sequence),
            Item::Retired(sequence) => self.retired.retain(|(retired, _)| *retired != sequence),
            _ => {}
        }
    }

    pub fn lost(&mut self, item: Item) {
        match item {
            Item::NewId(sequence) => self.new.iter_mut().filter(|new| new.sequence == sequence).for_each(|new| new.is_due = true),
            Item::Retired(sequence) => {
                self.retired.iter_mut().filter(|(retired, _)| *retired == sequence).for_each(|(_, is_due)| *is_due = true)
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::Kind;

    fn id(byte: u8) -> ConnectionId {
        ConnectionId::new(&[byte; 8]).unwrap()
    }

    fn ids() -> Ids {
        let mut ids = Ids::new(id(100), id(0));
        ids.set_client(8);
        ids
    }

    fn sent(ids: &mut Ids, room: usize) -> (Vec<u8>, Items) {
        let (mut out, mut items) = (Vec::new(), Items::default());
        ids.write_frames(room, &mut out, &mut items);
        assert!(out.len() <= room);
        (out, items)
    }

    fn retired(ids: &mut Ids) -> Vec<u64> {
        let (out, _) = sent(ids, 1200);
        let sequence = |frame| match frame {
            Ok(Frame::RetireConnectionId { sequence }) => sequence,
            other => panic!("{other:?}"),
        };
        if out.is_empty() { Vec::new() } else { crate::frame::frames(Kind::Short, &out).unwrap().map(sequence).collect() }
    }

    fn new(ids: &mut Ids, sequence: u8, retire_prior_to: u64) -> Result<(), Error> {
        ids.on_new(sequence.into(), retire_prior_to, id(sequence), [sequence; 16])
    }

    #[test]
    fn the_client_gets_three_and_a_new_one_for_each_that_it_retires() {
        let mut ids = ids();
        assert_eq!(ids.wanted(), 2);
        ids.give(id(101), [1; 16]);
        ids.give(id(102), [2; 16]);
        assert_eq!(ids.wanted(), 0);
        let (first, items) = sent(&mut ids, LARGEST_FRAME);
        let frame = Frame::NewConnectionId { sequence: 1, retire_prior_to: 0, id: id(101), reset_token: [1; 16] };
        assert_eq!(crate::frame::frames(Kind::Short, &first).unwrap().collect::<Vec<_>>(), [Ok(frame)]);
        sent(&mut ids, 1200);
        assert!(!ids.is_ready());
        items.iter().for_each(|item| ids.lost(item));
        assert_eq!(sent(&mut ids, 1200).0, first);
        items.iter().for_each(|item| ids.arrived(item));
        items.iter().for_each(|item| ids.lost(item));
        assert!(!ids.is_ready());

        assert_eq!(ids.on_retire(3, &id(100)), Err(Error::ProtocolViolation));
        assert_eq!(ids.on_retire(0, &id(100)), Err(Error::ProtocolViolation));
        ids.on_retire(0, &id(101)).unwrap();
        ids.on_retire(0, &id(101)).unwrap();
        assert_eq!((ids.take_gone(), ids.take_gone(), ids.wanted()), (Some(id(100)), None, 1));
        assert!(ids.ours().eq([&id(101), &id(102)]));
    }

    #[test]
    fn a_new_address_gets_a_new_id() {
        let mut ids = ids();
        assert_eq!((ids.switch(), *ids.current()), (Ok(false), id(0)));
        new(&mut ids, 2, 0).unwrap();
        new(&mut ids, 1, 0).unwrap();
        new(&mut ids, 1, 0).unwrap();
        assert_eq!(new(&mut ids, 3, 0), Err(Error::ConnectionIdLimit));
        ids.spare.pop();
        assert_eq!((ids.switch(), *ids.current()), (Ok(true), id(1)));
        assert_eq!(ids.switch(), Ok(true));
        assert_eq!((*ids.current(), retired(&mut ids)), (id(2), vec![0, 1]));
        // The first copy of a frame that came twice is the one that counts.
        new(&mut ids, 1, 0).unwrap();
        assert_eq!((*ids.current(), ids.spare.len(), retired(&mut ids)), (id(2), 0, vec![]));
    }

    #[test]
    fn the_client_retires_its_own() {
        let mut ids = ids();
        new(&mut ids, 1, 0).unwrap();
        new(&mut ids, 5, 4).unwrap();
        assert_eq!((*ids.current(), retired(&mut ids)), (id(5), vec![0, 1]));
        // This one was on its way for a long time.
        new(&mut ids, 3, 0).unwrap();
        assert_eq!((*ids.current(), retired(&mut ids)), (id(5), vec![3]));
    }

    #[test]
    fn ids_that_contradict_each_other() {
        let mut ids = ids();
        new(&mut ids, 1, 0).unwrap();
        for (sequence, byte) in [(1, 2), (2, 1), (0, 3), (4, 0)] {
            assert_eq!(ids.on_new(sequence, 0, id(byte), [0; 16]), Err(Error::ProtocolViolation));
        }
        let mut without = Ids::new(id(100), ConnectionId::default());
        assert_eq!(new(&mut without, 1, 0), Err(Error::ProtocolViolation));
    }

    /// CVE-2024-22189: each new id retires the one before, and the client never says that it has heard of it.
    #[test]
    fn a_flood_of_new_ids_ends() {
        let mut ids = ids();
        let error = (1..=255).find_map(|sequence| {
            let result = new(&mut ids, sequence, sequence.into());
            sent(&mut ids, 1200);
            result.err().map(|error| (sequence, error))
        });
        assert_eq!(error, Some((17, Error::ConnectionIdLimit)));
    }

    #[test]
    fn a_token_of_the_client_ends_the_connection() {
        let mut ids = ids();
        assert!(!ids.is_reset(&[0; 16]));
        new(&mut ids, 1, 0).unwrap();
        assert!(ids.is_reset(&[1; 16]) && !ids.is_reset(&[2; 16]) && !ids.is_reset(&[1; 15]));
    }
}
