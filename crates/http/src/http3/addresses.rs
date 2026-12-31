//! Whoever sends a datagram may name any address as its own. So little may go to an address until the client has answered from there: three times
//! what came (RFC 9000, section 8). Otherwise a server would make an attack on somebody else larger. Everything that leaves counts, whatever it is for,
//! and no datagram leaves that is larger than what is left.
use std::{
    net::SocketAddr,
    time::{Duration, Instant},
};

/// So many addresses are kept beside the one of the connection.
const OTHERS: usize = 16;
/// So many bytes more may one connection send. The question whether a client is there has 1,200, and a client whose address has changed without its
/// knowledge may have sent only a few from there.
const CREDIT: usize = 6000;
/// After this time, one byte of the credit comes back.
const BACK: Duration = Duration::from_millis(250);

/// The addresses of a connection that has heard from more than one.
pub struct Addresses {
    /// Where the connection is, and what came and was sent since then.
    at: SocketAddr,
    came: usize,
    sent: usize,
    /// What may go there without credit. None if the client has answered from there.
    room: Option<usize>,
    /// The credit that this address took.
    owed: usize,
    /// Where the client was before. It is asked there whether it has really left.
    former: Option<SocketAddr>,
    /// What may go to others.
    others: Vec<(SocketAddr, usize)>,
    debt: usize,
    since: Instant,
    /// The probes that were sent.
    probes: u64,
}

impl Addresses {
    /// The client has answered from `at`.
    pub fn new(at: SocketAddr, now: Instant, probes: u64) -> Self {
        Self { at, came: 0, sent: 0, room: None, owed: 0, former: None, others: Vec::new(), debt: 0, since: now, probes }
    }

    /// A datagram came from there, and the connection is `at` now.
    pub fn note(&mut self, from: SocketAddr, size: usize, at: SocketAddr) {
        self.go(at);
        // Everything counts for the address where the connection is.
        self.came += size;
        if from != at {
            self.give(from, 3 * size);
        } else if let Some(room) = &mut self.room {
            *room += 3 * size;
        }
    }

    /// The connection is there from now on. It may also be back, if nobody has answered.
    fn go(&mut self, at: SocketAddr) {
        if at == self.at {
            return;
        }
        match self.room {
            Some(room) => self.give(self.at, room),
            None => self.former = Some(self.at),
        }
        let room = self.others.iter().position(|other| other.0 == at).map_or(0, |place| self.others.remove(place).1);
        self.room = (self.former != Some(at)).then_some(room);
        (self.at, self.came, self.sent, self.owed) = (at, 0, 0, 0);
    }

    fn give(&mut self, to: SocketAddr, more: usize) {
        if let Some((_, room)) = self.others.iter_mut().find(|other| other.0 == to) {
            *room += more;
            return;
        }
        if self.others.len() == OTHERS {
            self.others.remove(0);
        }
        self.others.push((to, more));
    }

    /// Whether these bytes may go there, which are datagrams of so many bytes if there is more than one. The connection is `at`, and so many
    /// probes were sent with this one.
    pub fn allow(&mut self, now: Instant, at: SocketAddr, to: SocketAddr, size: usize, segment: Option<usize>, probes: u64) -> bool {
        self.go(at);
        let is_probe = std::mem::replace(&mut self.probes, probes) != probes;
        if to != at {
            let other = self.others.iter_mut().find(|other| other.0 == to && other.1 >= size);
            return self.former == Some(to) || other.map(|other| other.1 -= size).is_some();
        }
        let Some(room) = &mut self.room else { return true };
        let before = segment.map_or(0, |segment| (size - 1) / segment * segment);
        if !is_probe && self.sent + before >= 3 * self.came {
            // No datagram begins when nothing is left, unless the client has answered.
            self.room = None;
            self.debt = self.debt.saturating_sub(self.owed);
            return true;
        }
        self.sent += size;
        let back = now.saturating_duration_since(self.since).as_millis() / BACK.as_millis();
        self.debt = self.debt.saturating_sub(back as usize);
        self.since += BACK * back as u32;
        let more = size.saturating_sub(*room);
        if more > 0 && (is_probe || self.debt + more > CREDIT) {
            return false;
        }
        *room -= size - more;
        self.debt += more;
        self.owed += more;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(number: u16) -> SocketAddr {
        ([10, 0, 0, 1], number).into()
    }

    #[test]
    fn a_question_from_elsewhere_brings_no_more_than_three_times_its_size() {
        let (own, now) = (address(1), Instant::now());
        let mut addresses = Addresses::new(own, now, 0);
        for (number, size, sent) in [(2, 40, 0), (3, 399, 0), (4, 400, 1), (5, 1200, 3)] {
            let other = address(number);
            addresses.note(other, size, own);
            let went = (0..10).filter(|_| addresses.allow(now, own, other, 1200, None, 0)).count();
            assert_eq!(went, sent, "{size} bytes");
        }
        // An answer to somebody of whom nothing is known any more.
        (10..30).for_each(|number| addresses.note(address(number), 1200, own));
        assert!(!addresses.allow(now, own, address(10), 1200, None, 0));
        assert!(addresses.allow(now, own, address(29), 1200, None, 0));
        // The client itself never waits.
        assert!((0..100).all(|_| addresses.allow(now, own, own, 60_000, Some(1200), 0)));
    }

    #[test]
    fn an_address_without_an_answer_gets_little() {
        let (own, mut now) = (address(1), Instant::now());
        // Three times the 40 bytes of each packet make 36,000, and the credit is 6,000.
        for (width, expected) in [(300, 5), (2, 34)] {
            let mut addresses = Addresses::new(own, now, 0);
            let mut went = [0; 3];
            for time in 0..300 {
                let other = address(2 + time % width);
                let probes = time.into();
                addresses.note(other, 40, other);
                // The question whether the client is there, the one whether it has left, and a probe.
                went[0] += usize::from(addresses.allow(now, other, other, 1200, None, probes));
                went[1] += usize::from(addresses.allow(now, other, own, 1200, None, probes));
                went[2] += usize::from(addresses.allow(now, other, other, 1326, None, probes + 1));
            }
            assert_eq!(went, [expected, 300, 0], "{width} addresses");
            // Five minutes later there is credit for one more.
            now += Duration::from_secs(300);
            let again = (1000..1010).map(address).filter(|&other| {
                addresses.note(other, 40, other);
                addresses.allow(now, other, other, 1200, None, 300)
            });
            assert_eq!(again.count(), 1);
        }
    }

    #[test]
    fn a_client_that_answers_from_its_new_address_has_all_of_its_credit_again() {
        let now = Instant::now();
        let mut addresses = Addresses::new(address(0), now, 0);
        for number in 1..100 {
            let at = address(number);
            addresses.note(at, 40, at);
            assert!(addresses.allow(now, at, at, 1200, None, 0));
            // It only goes on after the answer.
            addresses.note(at, 1200, at);
            assert!((0..100).all(|_| addresses.allow(now, at, at, 12_000, Some(1200), 0)));
        }
    }

    #[test]
    fn a_connection_that_comes_back_goes_on() {
        let (own, other, now) = (address(1), address(2), Instant::now());
        let mut addresses = Addresses::new(own, now, 0);
        addresses.note(other, 40, other);
        assert!(addresses.allow(now, other, other, 1200, None, 0));
        // Nobody has answered.
        assert!((0..100).all(|_| addresses.allow(now, own, own, 60_000, Some(1200), 0)));
    }
}
