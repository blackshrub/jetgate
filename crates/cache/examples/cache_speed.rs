//! Prints how long one hit takes: for one page that all threads want, and for many pages.
use cache::{Ask, Found, Look, Near, Settings, Store};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

const PAGES: usize = 10_000;
const HEAD: &[u8] = b"Host: example.com\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64)\r\nAccept: text/html\r\n\
    Accept-Language: en-US,en;q=0.5\r\nAccept-Encoding: gzip, deflate, br, zstd\r\nConnection: keep-alive\r\n";

struct Site {
    store: Store,
    settings: Arc<Settings>,
    keys: Vec<String>,
}

impl Site {
    fn new(answer: &str) -> Self {
        let keys = (0..PAGES).map(|number| format!("https://example.com/shop/page/{number}")).collect();
        let site = Self { store: Store::new(1 << 30, Duration::from_secs(3600)), settings: Arc::default(), keys };
        for key in &site.keys {
            let Found::Fetch(mut fill) = site.find(key) else { panic!("not empty") };
            assert!(fill.head(200, answer.as_bytes(), 1) && fill.piece(vec![0; 10_000].into(), 1));
            fill.commit(1).expect("there is room");
        }
        site
    }

    fn ask<'a>(&'a self, key: &'a str) -> Ask<'a> {
        Ask { method: "GET", key: key.as_bytes(), head: HEAD.into(), settings: &self.settings }
    }

    fn find(&self, key: &str) -> Found {
        self.store.find(&self.ask(key), 1)
    }

    fn hits(&self, start: usize, pages: usize, time: Duration) -> f64 {
        let (begin, mut hits, near) = (Instant::now(), 0, Near::<()>::default());
        while begin.elapsed() < time {
            for step in 0..1000 {
                let key = &self.keys[(start + (hits + step) * 7919) % pages];
                assert!(matches!(near.find(&self.store, &self.ask(key), 1), Look::Near(_) | Look::Far(Found::Fresh(_))));
            }
            hits += 1000;
        }
        begin.elapsed().as_nanos() as f64 / hits as f64
    }

    /// The best of five short runs, for other programs on the machine disturb some of them.
    fn best(&self, threads: usize, pages: usize) -> f64 {
        (0..5).map(|_| self.measure(threads, pages)).fold(f64::INFINITY, f64::min)
    }

    /// Nanoseconds for one hit, as one thread sees it.
    fn measure(&self, threads: usize, pages: usize) -> f64 {
        let ready = Barrier::new(threads);
        let run = &|number: usize| {
            ready.wait();
            self.hits(number * 1231, pages, Duration::from_millis(120))
        };
        thread::scope(|scope| {
            let all: Vec<_> = (0..threads).map(|number| scope.spawn(move || run(number))).collect();
            all.into_iter().map(|thread| thread.join().expect("a hit")).sum::<f64>() / threads as f64
        })
    }
}

fn main() {
    for (name, vary) in [("one form", ""), ("with Vary: Accept-Encoding", "Vary: Accept-Encoding\r\n")] {
        let site = Site::new(&format!("Cache-Control: max-age=3600\r\n{vary}"));
        for threads in [1, 4, 8] {
            let (one, many) = (site.best(threads, 1), site.best(threads, PAGES));
            println!("{name}, {threads} threads: {one:.0} ns for one page, {many:.0} ns for {PAGES} pages");
        }
    }
}
