//! How fast an answer may leave if its block has a `speed`.

use crate::runtime::{here, sleep};
use std::time::Duration;

/// So often in a second some of the answer leaves.
const STEPS: u64 = 10;

/// An answer that gets only so many bytes in a second.
pub struct Pace {
    /// The bytes of one step.
    step: u64,
    /// So many may leave before anybody looks at the clock.
    open: u64,
    /// When the last step was due.
    due: u64,
}

impl Pace {
    /// The first bytes leave as fast as they can, and nothing waits if there is no speed.
    pub fn new(speed: u64, after: u64) -> Option<Box<Self>> {
        let step = speed.div_ceil(STEPS);
        (speed > 0).then(|| Box::new(Self { step, open: after.saturating_add(step), due: 0 }))
    }

    /// Waits until more may leave, and says how much of this it is. Whatever the task waits for next may take this long.
    pub async fn next(&mut self, wanted: usize, time: Duration) -> usize {
        if self.open == 0 && wanted > 0 {
            let now = here().now();
            // What a slow visitor has missed does not come all at once later.
            self.due = (self.due + 1000 / STEPS).max(now);
            let wait = Duration::from_millis(self.due - now);
            here().limit(wait + time);
            if !wait.is_zero() {
                sleep(wait).await;
            }
            self.open = self.step;
        }
        let part = self.open.min(wanted as u64);
        self.open -= part;
        part as usize
    }
}
