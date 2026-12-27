//! Many threads fill, read, renew and purge at the same time.
mod common;
use cache::{Fill, Found, Stored};
use common::{Dice, Site};
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const LIMIT: u64 = 2 << 20;

struct Worker<'a> {
    site: &'a Site,
    clock: &'a AtomicU64,
    dice: Dice,
    waits: u64,
}

impl Worker<'_> {
    fn now(&self) -> u64 {
        self.clock.fetch_add(1, SeqCst)
    }

    fn fill(&mut self, page: u8, mut fill: Fill) {
        let answers = ["Cache-Control: max-age=1\r\n", "Cache-Control: max-age=9\r\nVary: Accept\r\n", "Cache-Control: private\r\n"];
        let answer = answers[[0, 0, 0, 0, 1, 1, 2][self.dice.roll(7) as usize]];
        if !fill.head(200, answer.as_bytes(), self.now()) {
            return;
        }
        for _ in 0..self.dice.roll(8) {
            fill.piece(vec![page; self.dice.roll(9000) as usize].into(), self.now());
        }
        if self.dice.roll(5) > 0 {
            fill.commit(self.now());
        }
    }

    fn check(&self, page: u8, stored: &Stored) {
        assert!(stored.pieces().iter().all(|piece| piece.iter().all(|byte| *byte == page)));
    }

    /// One visitor, until it has a page or was sent to the application.
    fn visit(&mut self, page: u8) {
        let accept = ["", "Accept: a\r\n"][self.dice.roll(2) as usize];
        let mut found = self.site.ask(&format!("/{}/{page}", page % 3), accept, self.now());
        loop {
            found = match found {
                Found::Fresh(stored) | Found::Stale(stored) => return self.check(page, &stored),
                Found::Fetch(fill) => return self.fill(page, fill),
                Found::Renew { old, fill, .. } if self.dice.roll(2) == 0 => {
                    self.check(page, &old);
                    return self.check(page, &fill.refresh(b"", self.now()).unwrap());
                }
                Found::Renew { fill, .. } => return self.fill(page, fill),
                Found::Wait(mut ticket) => {
                    let (wake, woken) = mpsc::channel();
                    ticket.on_news(move || wake.send(()).unwrap());
                    woken.recv_timeout(Duration::from_secs(20)).expect("a lost waiter");
                    self.waits += 1;
                    ticket.again(self.now())
                }
            }
        }
    }

    fn work(&mut self, end: Instant) {
        while Instant::now() < end {
            let page = self.dice.roll(200) as u8;
            // Half of all visits are for a few pages, so that many want the same.
            self.visit(if page < 100 { page % 5 } else { page });
            match self.dice.roll(300) {
                0 => _ = self.site.store.purge_all(),
                1 => _ = self.site.store.purge_beginning(b"/1/"),
                2..8 => _ = self.site.store.purge(format!("/{}/{page}", page % 3).as_bytes()),
                8..12 => self.site.store.sweep(self.now()),
                _ => {}
            }
        }
    }
}

#[test]
fn the_limit_holds_and_nobody_is_forgotten() {
    // A time limit so far away that only the end of a fetch can wake those who wait.
    let site = Site::new(LIMIT, |settings| settings.together = Some(Duration::from_secs(1 << 40)));
    let empty = site.store.numbers().bytes;
    let (clock, end) = (AtomicU64::new(1), Instant::now() + Duration::from_secs(3));
    let waits: u64 = thread::scope(|scope| {
        let (site, clock) = (&site, &clock);
        let watcher = scope.spawn(move || {
            let mut most = 0;
            while Instant::now() < end {
                most = most.max(site.store.numbers().bytes);
            }
            most
        });
        let start = |seed: u64| {
            scope.spawn(move || {
                let mut worker = Worker { site, clock, dice: Dice(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15)), waits: 0 };
                worker.work(end);
                worker.waits
            })
        };
        let workers: Vec<_> = (1..=12).map(start).collect();
        let most = watcher.join().unwrap();
        assert!(most <= LIMIT && most > LIMIT / 2, "{most}");
        workers.into_iter().map(|worker| worker.join().unwrap()).sum()
    });
    let numbers = site.store.numbers();
    assert!(waits > 100 && numbers.hits > 100 && numbers.stale > 0, "{waits} {numbers:?}");
    site.store.purge_all();
    assert_eq!((site.store.numbers().pages, site.store.numbers().bytes), (0, empty));
}
