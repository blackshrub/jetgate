//! When the client hears that its packets have arrived, RFC 9000 section 13.2.
use crate::frame::{self, Ecn};
use crate::ranges::Ranges;
use std::time::{Duration, Instant};

/// The transport parameter max_ack_delay has this as its default, so we do not send it.
const DELAY: Duration = Duration::from_millis(25);
/// So many packets that ask for an ACK get one at once.
const ENOUGH: u32 = 2;
/// The default of the transport parameter ack_delay_exponent.
const EXPONENT: u32 = 3;
const CE: u8 = 3;

/// The packets that came with the keys of one space.
#[derive(Debug, Default)]
pub struct Acks {
    seen: Ranges,
    /// When the one with the highest number came.
    newest: Option<Instant>,
    /// How many ask for an ACK and have none yet, and when it has to leave.
    asking: u32,
    due: Option<Instant>,
    /// ECT(0), ECT(1) and CE.
    marks: [u64; 3],
}

impl Acks {
    pub fn expected(&self) -> u64 {
        self.seen.expected()
    }

    /// False: it came before. Only to be asked about a packet that could be opened.
    pub fn insert(&mut self, number: u64) -> bool {
        self.seen.insert(number)
    }

    /// `expected` is that of before `insert`, `is_early` says that it belongs to the handshake, which cannot wait. True: no packet has
    /// a higher number.
    pub fn came(&mut self, now: Instant, number: u64, expected: u64, asks: bool, ecn: Option<u8>, is_early: bool) -> bool {
        if let Some(count) = ecn.and_then(|ecn| self.marks.get_mut([usize::MAX, 1, 0, 2][usize::from(ecn & CE)])) {
            *count += 1;
        }
        let is_newest = number >= expected;
        if is_newest {
            self.newest = Some(now);
        }
        if asks {
            self.asking += 1;
            let is_urgent = is_early || self.asking >= ENOUGH || number != expected || ecn == Some(CE);
            let at = if is_urgent { now } else { now + DELAY };
            self.due = Some(self.due.map_or(at, |due| due.min(at)));
        }
        is_newest
    }

    pub fn due(&self) -> Option<Instant> {
        self.due
    }

    pub fn is_due(&self, now: Instant) -> bool {
        self.due.is_some_and(|due| due <= now)
    }

    /// Writes an ACK if one is missing, and returns the highest number in it. The packet may still be given up until `written`.
    pub fn write(&self, now: Instant, room: usize, out: &mut Vec<u8>) -> Option<u64> {
        let (highest, newest) = (self.seen.iter().next()?.1, self.newest?);
        let delay = now.saturating_duration_since(newest).as_micros() as u64 >> EXPONENT;
        let [ect0, ect1, ce] = self.marks;
        let ecn = (self.marks != [0; 3]).then_some(Ecn { ect0, ect1, ce });
        let ranges = self.seen.iter().map(|(low, high)| low..=high);
        (self.asking > 0 && frame::write_ack(ranges, delay, ecn, room, out)).then_some(highest)
    }

    pub fn written(&mut self) {
        (self.asking, self.due) = (0, None);
    }

    /// The client has an ACK that went up to this number.
    pub fn arrived(&mut self, highest: u64) {
        self.seen.forget(highest);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{Frame, frames};
    use crate::packet::Kind;

    fn come(acks: &mut Acks, now: Instant, number: u64, asks: bool, ecn: Option<u8>) -> bool {
        let expected = acks.expected();
        acks.insert(number) && acks.came(now, number, expected, asks, ecn, false)
    }

    #[test]
    fn one_packet_waits_and_two_do_not() {
        let (mut acks, now) = (Acks::default(), Instant::now());
        assert!(come(&mut acks, now, 0, false, None));
        assert_eq!((acks.due(), acks.write(now, 99, &mut Vec::new())), (None, None));
        come(&mut acks, now, 1, true, None);
        assert_eq!((acks.due(), acks.is_due(now)), (Some(now + DELAY), false));
        come(&mut acks, now, 2, true, None);
        assert!(acks.is_due(now));
        acks.written();
        assert_eq!(acks.due(), None);
    }

    #[test]
    fn holes_and_marks_do_not_wait() {
        let now = Instant::now();
        for (number, ecn, is_due) in [(1, None, true), (0, Some(3), true), (0, Some(2), false), (0, Some(0), false)] {
            let mut acks = Acks::default();
            come(&mut acks, now, number, true, ecn);
            assert_eq!(acks.is_due(now), is_due, "{number} {ecn:?}");
        }
        let mut acks = Acks::default();
        assert!(come(&mut acks, now, 5, false, None));
        assert!(!come(&mut acks, now, 3, true, None) && acks.is_due(now));
        let mut early = Acks::default();
        early.insert(0);
        early.came(now, 0, 0, true, None, true);
        assert!(early.is_due(now));
    }

    #[test]
    fn what_the_client_reads() {
        let (mut acks, now) = (Acks::default(), Instant::now());
        for (number, ecn) in [(0, 2), (1, 2), (4, 1), (5, 3), (3, 0)] {
            come(&mut acks, now + Duration::from_micros(80 * number), number, true, Some(ecn));
        }
        let mut out = Vec::new();
        assert_eq!(acks.write(now + Duration::from_micros(480), 99, &mut out), Some(5));
        let read: Vec<_> = frames(Kind::Short, &out).unwrap().collect();
        let [Ok(Frame::Ack(ack))] = read[..] else { panic!("{read:?}") };
        assert_eq!((ack.largest, ack.delay, ack.ecn), (5, 10, Some(Ecn { ect0: 2, ect1: 1, ce: 1 })));
        assert!(ack.ranges().eq([3..=5, 0..=1]));
        acks.arrived(5);
        assert!(!acks.insert(2) && acks.insert(6));
    }
}
