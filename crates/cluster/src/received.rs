//! Which purges of the other servers have arrived, so that one that is lost for good is noticed.

use crate::{Message, Sender, message::place_of};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    mem,
};

/// No server repeats more purges than this at once. When more are missing, some of them do not come any more.
const MOST_MISSING: u64 = 10_000;

/// What is known about the purges of each server. The time may come from any clock that never goes back.
#[derive(Default)]
pub struct Received {
    known: HashMap<u32, Purges>,
    /// A purge can get here before the first count from that start of the server.
    early: HashMap<u32, ([u8; 16], BTreeSet<u64>)>,
}

struct Purges {
    /// The start of the server that they belong to. Version 1.0.0 does not count its purges and has none here.
    start: Option<[u8; 16]>,
    /// The last one that is known to exist.
    last: u64,
    /// Those that have not come, and since when that is known.
    missing: BTreeMap<u64, u64>,
    are_too_many: bool,
}

impl Received {
    /// Notes what a message says about purges. `true` if one is lost: it has been missing for `repeated_ms`, or its server has ended or
    /// started again and does not repeat it. All caches have to be emptied then.
    pub fn hear(&mut self, sender: &Sender, message: &Message, now_ms: u64, repeated_ms: u64) -> bool {
        // What had come to an end before the first word of a server does not matter here.
        let (start, purges, before, for_ms) = match *message {
            Message::Alive { .. } => (None, 0, 0, repeated_ms),
            Message::Told { purges, open, ends } => {
                (Some(sender.start), purges, purges.saturating_sub(open), if ends { 0 } else { repeated_ms })
            }
            Message::Purge { number, .. } => {
                let place = place_of(number);
                if let Some(its) = self.known.get_mut(&sender.number).filter(|its| its.start == Some(sender.start)) {
                    its.arrived(place, now_ms);
                } else {
                    let (start, early) = self.early.entry(sender.number).or_default();
                    if *start != sender.start {
                        *start = sender.start;
                        early.clear();
                    }
                    early.insert(place);
                    if early.len() as u64 > MOST_MISSING {
                        early.pop_first();
                    }
                }
                return false;
            }
            _ => return false,
        };
        let new = || Purges { start, last: before, missing: BTreeMap::new(), are_too_many: false };
        let its = self.known.entry(sender.number).or_insert_with(new);
        let gone = (its.start != start).then(|| mem::replace(its, new()));
        its.know(purges, now_ms);
        if self.early.get(&sender.number).is_some_and(|(seen, _)| Some(*seen) == start)
            && let Some((_, early)) = self.early.remove(&sender.number)
        {
            for place in early {
                its.arrived(place, now_ms);
            }
        }
        let is_lost = its.are_lost(now_ms, for_ms);
        gone.is_some_and(|mut gone| gone.are_lost(now_ms, 0)) || is_lost
    }

    /// All caches are empty now, so nothing that is missing matters any more.
    pub fn emptied(&mut self) {
        self.known.values_mut().for_each(|its| _ = its.are_lost(0, 0));
    }

    /// Whether [`Message::Bye`] counts from this server. One that counts its purges ends with [`Message::Told`], because somebody can pass
    /// on a `Bye` that was meant for another server.
    pub fn takes_bye(&self, server: u32) -> bool {
        self.known.get(&server).is_some_and(|its| its.start.is_none())
    }
}

impl Purges {
    /// So many exist.
    fn know(&mut self, purges: u64, now_ms: u64) {
        if self.missing.len() as u64 + purges.saturating_sub(self.last) > MOST_MISSING {
            self.missing.clear();
            self.are_too_many = true;
        } else {
            self.missing.extend((self.last + 1..=purges).map(|place| (place, now_ms)));
        }
        self.last = self.last.max(purges);
    }

    fn arrived(&mut self, place: u64, now_ms: u64) {
        self.know(place, now_ms);
        self.missing.remove(&place);
    }

    /// Whether one has been missing for so long. It is said once.
    fn are_lost(&mut self, now_ms: u64, for_ms: u64) -> bool {
        // The first one has been missing for the longest time.
        let is_late = self.missing.first_key_value().is_some_and(|(_, since)| now_ms.saturating_sub(*since) >= for_ms);
        let are_lost = mem::take(&mut self.are_too_many) || is_late;
        if are_lost {
            self.missing.clear();
        }
        are_lost
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REPEATED: u64 = 62_000;

    fn sender(start: u8) -> Sender {
        Sender { number: 7, start: [start; 16] }
    }

    fn told(purges: u64, open: u64) -> Message {
        Message::Told { purges, open, ends: false }
    }

    fn purge(number: u64) -> Message {
        Message::Purge { number, store: 0, key: Vec::new(), is_beginning: true }
    }

    #[test]
    fn a_purge_that_never_comes_is_lost_once() {
        let mut received = Received::default();
        let mut hear = |message: &Message, now| received.hear(&sender(1), message, now, REPEATED);
        assert!(!hear(&told(40, 0), 0), "those before the first word do not matter");
        // They may come in any order, and twice.
        assert!([42, 41, 42].iter().all(|number| !hear(&purge(*number), 1_000)));
        assert!(!hear(&told(42, 0), 500_000));
        assert!(!hear(&purge(44), 500_000) && !hear(&told(44, 2), 561_999));
        assert!(hear(&told(44, 0), 562_000), "number 43 has not come");
        assert!(!hear(&told(44, 0), 900_000));
    }

    #[test]
    fn those_that_wait_at_the_first_word_have_to_come() {
        let mut received = Received::default();
        let mut hear = |message: &Message, now| received.hear(&sender(1), message, now, REPEATED);
        assert!(!hear(&told(40, 2), 0) && !hear(&purge(39), 100) && !hear(&told(40, 1), 61_999));
        assert!(hear(&told(40, 0), 62_000));
    }

    #[test]
    fn a_purge_can_arrive_before_the_first_count() {
        for first in [1, 2] {
            let mut received = Received::default();
            let mut hear = |start, message: &Message| received.hear(&sender(start), message, 0, REPEATED);
            assert!(!hear(first, &purge(40)) && !hear(first, &purge(40)));
            assert!(!hear(1, &told(40, 1)));
            let end = Message::Told { purges: 40, open: 0, ends: true };
            assert_eq!(hear(1, &end), first != 1, "only a purge from the same start counts");
        }
        let mut received = Received::default();
        let mut hear = |message: &Message, now| received.hear(&sender(1), message, now, REPEATED);
        assert!(!hear(&purge(40), 0) && !hear(&told(40, 2), 0));
        assert!(hear(&told(40, 0), REPEATED), "number 39 is still missing");
    }

    #[test]
    fn a_server_that_ends_or_starts_again_repeats_nothing() {
        let mut received = Received::default();
        let mut hear = |start, message: &Message| received.hear(&sender(start), message, 1_000, REPEATED);
        assert!(!hear(1, &told(3, 0)) && hear(1, &Message::Told { purges: 4, open: 1, ends: true }));
        assert!(!hear(2, &told(0, 0)) && !hear(2, &told(1, 1)), "it may be on its way");
        assert!(hear(3, &told(0, 0)) && !hear(3, &told(0, 0)));
        assert!(!hear(3, &told(1, 1)) && hear(3, &Message::Alive { since_ms: 5 }), "version 1.0.0 takes its place");
    }

    #[test]
    fn what_was_missing_does_not_matter_to_an_empty_cache() {
        let mut received = Received::default();
        assert!(!received.hear(&sender(1), &told(0, 0), 0, REPEATED) && !received.hear(&sender(1), &told(1, 1), 0, REPEATED));
        received.emptied();
        assert!(!received.hear(&sender(1), &told(1, 0), 100_000, REPEATED));
        // More than any server repeats are lost at once.
        assert!(!received.hear(&sender(1), &told(1 + MOST_MISSING, 0), 100_000, REPEATED));
        assert!(received.hear(&sender(1), &told(2 + MOST_MISSING, 0), 100_000, REPEATED));
    }

    #[test]
    fn a_farewell_counts_only_from_version_1_0_0() {
        let mut received = Received::default();
        assert!(!received.takes_bye(7), "nobody knows this server");
        received.hear(&sender(1), &Message::Alive { since_ms: 5 }, 0, REPEATED);
        assert!(received.takes_bye(7));
        received.hear(&sender(2), &told(0, 0), 0, REPEATED);
        assert!(!received.takes_bye(7));
    }
}
