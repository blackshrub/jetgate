//! What still waits for an answer.

use crate::{Message, message::place_of};
use std::collections::BTreeMap;

/// So long after the first time a message goes out again. Each further pause is twice as long.
const FIRST_MS: u64 = 100;
/// No pause is longer.
const LONGEST_MS: u64 = 1_000;

/// The messages that not every server has answered yet, by their numbers. The time may come from any clock that never goes back.
#[derive(Default)]
pub struct Pending(BTreeMap<u64, Waiting>);

struct Waiting {
    message: Message,
    silent: Vec<u32>,
    again_ms: u64,
    pause_ms: u64,
    until_ms: u64,
}

/// What has to be done now.
#[derive(Debug, PartialEq, Eq)]
pub enum Due {
    /// Seal this again and send it to these servers.
    Again { message: Message, to: Vec<u32> },
    /// The time is over, and these servers have not answered.
    GivenUp { message: Message, silent: Vec<u32> },
}

impl Pending {
    /// This has just gone out to these servers and is given up after `for_ms`. A message that wants no answer is not kept.
    pub fn add(&mut self, message: Message, to: Vec<u32>, now_ms: u64, for_ms: u64) {
        if let Some(number) = message.number()
            && !to.is_empty()
        {
            let (again_ms, until_ms) = (now_ms + FIRST_MS, now_ms + for_ms);
            self.0.insert(number, Waiting { message, silent: to, again_ms, pause_ms: FIRST_MS, until_ms });
        }
    }

    /// A server has answered. `true` if it was the last one that was missing.
    pub fn heard(&mut self, from: u32, number: u64) -> bool {
        let Some(waiting) = self.0.get_mut(&number) else { return false };
        waiting.silent.retain(|&server| server != from);
        let is_done = waiting.silent.is_empty();
        if is_done {
            self.0.remove(&number);
        }
        is_done
    }

    /// Who has not answered yet. Nobody once all have, or once [`Pending::due`] has given it up.
    pub fn silent(&self, number: u64) -> &[u32] {
        self.0.get(&number).map(|waiting| &waiting.silent[..]).unwrap_or_default()
    }

    /// Whether this server has not answered something yet.
    pub fn waits_for(&self, server: u32) -> bool {
        self.0.values().any(|waiting| waiting.silent.contains(&server))
    }

    /// How many of the last ones of so many purges somebody may still lack: all from the oldest one on that waits for an answer.
    pub fn open(&self, purges: u64) -> u64 {
        // The numbers of purges are lower than those of proofs.
        let oldest = self.0.first_key_value().filter(|(_, waiting)| matches!(waiting.message, Message::Purge { .. }));
        oldest.map_or(0, |(number, _)| (purges + 1).saturating_sub(place_of(*number)))
    }

    /// When there is something to do next.
    pub fn next_ms(&self) -> Option<u64> {
        self.0.values().map(|waiting| waiting.again_ms.min(waiting.until_ms)).min()
    }

    /// Leaves at most `most` messages and counts the purge messages that had to make room.
    pub fn shorten(&mut self, most: usize) -> usize {
        let too_many = self.0.len().saturating_sub(most);
        (0..too_many).filter_map(|_| self.0.pop_first()).filter(|(_, waiting)| matches!(waiting.message, Message::Purge { .. })).count()
    }

    pub fn due(&mut self, now_ms: u64) -> Vec<Due> {
        let mut due = Vec::new();
        self.0.retain(|_, waiting| {
            let (message, silent) = (&waiting.message, &waiting.silent);
            if now_ms >= waiting.until_ms {
                due.push(Due::GivenUp { message: message.clone(), silent: silent.clone() });
                return false;
            }
            if now_ms >= waiting.again_ms {
                due.push(Due::Again { message: message.clone(), to: silent.clone() });
                waiting.pause_ms = (waiting.pause_ms * 2).min(LONGEST_MS);
                waiting.again_ms = now_ms + waiting.pause_ms;
            }
            true
        });
        due
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proof(number: u64) -> Message {
        Message::Proof { number, answer: "token.thumb".to_owned() }
    }

    #[test]
    fn one_that_never_answers_is_asked_ever_more_rarely_and_then_given_up() {
        let mut pending = Pending::default();
        pending.add(proof(7), vec![1, 2, 3], 1_000, 5_000);
        assert!(!pending.heard(1, 7) && !pending.heard(3, 7));
        let mut again = Vec::new();
        while let Some(now) = pending.next_ms() {
            assert_eq!(pending.silent(7), [2]);
            assert_eq!(pending.due(now - 1), []);
            match pending.due(now).remove(0) {
                Due::Again { message, to } => {
                    assert_eq!((message, to), (proof(7), vec![2]));
                    again.push(now - 1_000);
                }
                Due::GivenUp { message, silent } => assert_eq!((message, silent, now), (proof(7), vec![2], 6_000)),
            }
        }
        assert_eq!(again, [100, 300, 700, 1_500, 2_500, 3_500, 4_500]);
        assert!(pending.silent(7).is_empty());
    }

    #[test]
    fn it_ends_with_the_last_answer() {
        let mut pending = Pending::default();
        pending.add(proof(7), vec![1, 2], 1_000, 20_000);
        pending.add(proof(8), vec![1, 2], 1_050, 20_000);
        assert!(!pending.heard(2, 7));
        // Twice the same, from a stranger, and for a number that nobody knows.
        assert!(!pending.heard(2, 7) && !pending.heard(3, 7) && !pending.heard(1, 9));
        assert_eq!((pending.silent(7), pending.silent(8)), (&[1][..], &[1, 2][..]));
        assert!(pending.waits_for(1) && pending.waits_for(2) && !pending.waits_for(3));
        assert!(pending.heard(1, 7));
        assert_eq!(pending.next_ms(), Some(1_150));
        assert!(!pending.heard(1, 8) && pending.heard(2, 8));
        assert_eq!(pending.next_ms(), None);
    }

    #[test]
    fn the_oldest_make_room() {
        let mut pending = Pending::default();
        (1..=5).for_each(|number| pending.add(proof(number), vec![1], 1_000, 20_000));
        assert_eq!(pending.shorten(3), 0, "no purge among the two messages removed");
        assert_eq!((pending.silent(2), pending.silent(3)), (&[][..], &[1][..]));
    }

    #[test]
    fn only_purges_that_make_room_count_as_lost() {
        let mut pending = Pending::default();
        let purge = Message::Purge { number: 1, store: 0, key: Vec::new(), is_beginning: true };
        for message in [purge, proof(1 << 63), proof((1 << 63) + 1)] {
            pending.add(message, vec![1], 1_000, 20_000);
        }
        assert_eq!(pending.shorten(1), 1);
        assert_eq!(pending.shorten(1), 0);
        assert_eq!(pending.silent((1 << 63) + 1), &[1]);
    }

    #[test]
    fn only_what_wants_an_answer_waits() {
        let mut pending = Pending::default();
        pending.add(Message::Heard { number: 7 }, vec![1], 1_000, 20_000);
        pending.add(proof(8), vec![], 1_000, 20_000);
        assert_eq!(pending.next_ms(), None);
    }

    #[test]
    fn counts_from_the_oldest_purge_that_waits() {
        let purge = |number| Message::Purge { number, store: 0, key: Vec::new(), is_beginning: true };
        let mut pending = Pending::default();
        pending.add(proof(1 << 63), vec![1], 1_000, 20_000);
        assert_eq!(pending.open(9), 0);
        [5, 7, 9].into_iter().for_each(|number| pending.add(purge(number), vec![1], 1_000, 20_000));
        assert_eq!(pending.open(9), 5);
        pending.heard(1, 5);
        assert_eq!(pending.open(9), 3);
    }
}
