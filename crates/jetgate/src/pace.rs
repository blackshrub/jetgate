//! How fast an answer may leave if its block has a `speed`.

use crate::runtime::{here, sleep};
use std::time::Duration;

/// So often in a second some of the answer leaves.
const STEPS: u64 = 10;

/// An answer that gets only so many bytes in a second.
pub struct Pace {
    speed: u64,
    /// Fractions of a byte kept for the next step, in tenths.
    remainder: u64,
    /// So many may leave before anybody looks at the clock.
    open: u64,
    /// When the next step is due.
    due: u64,
}

impl Pace {
    /// The first bytes leave as fast as they can, and nothing waits if there is no speed.
    pub fn new(speed: u64, after: u64) -> Option<Box<Self>> {
        // Round up the first step only. Even one byte per second can start at once.
        (speed > 0).then(|| Box::new(Self { speed, remainder: STEPS - 1, open: after, due: 0 }))
    }

    /// At very low speeds a whole byte can take several steps.
    fn allowance(&mut self, now: u64) -> Duration {
        let mut due = self.due;
        loop {
            self.remainder += self.speed % STEPS;
            self.open = self.speed / STEPS + self.remainder / STEPS;
            self.remainder %= STEPS;
            if self.open != 0 {
                break;
            }
            due += 1000 / STEPS;
        }
        // What a slow visitor has missed does not come all at once later.
        self.due = due.max(now) + 1000 / STEPS;
        Duration::from_millis(due.saturating_sub(now))
    }

    /// Waits until more may leave, and says how much of this it is. Whatever the task waits for next may take this long.
    pub async fn next(&mut self, wanted: usize, time: Duration) -> usize {
        if self.open == 0 && wanted > 0 {
            let wait = self.allowance(here().now());
            here().limit(wait + time);
            if !wait.is_zero() {
                sleep(wait).await;
            }
        }
        let part = self.open.min(wanted as u64);
        self.open -= part;
        part as usize
    }
}

#[test]
fn each_second_gets_the_requested_number_of_bytes() {
    assert!(Pace::new(0, 0).is_none());
    for speed in [1, 3, 5, 9, 10, 11, 19, 20, 1024, u64::MAX] {
        let mut pace = Pace::new(speed, 8).unwrap();
        assert_eq!(pace.open, 8);
        let mut now = 40_000;
        for end in [41_000, 42_000] {
            let mut bytes = 0;
            for _ in 0..speed.min(STEPS) {
                now += pace.allowance(now).as_millis() as u64;
                assert!((end - 1000..end).contains(&now), "{speed} bytes/s at {now}");
                bytes += pace.open;
            }
            assert_eq!(bytes, speed);
        }
        assert!(pace.allowance(60_000).is_zero());
        assert!(!pace.allowance(60_000).is_zero());
    }
}
