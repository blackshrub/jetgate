//! What the tests share.
#![allow(dead_code)]
use cache::{Ask, Fill, Found, Settings, Store, Stored, Ticket};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::Duration;

/// Fri, 15 Jan 2027 08:00:00 GMT, in milliseconds.
pub const NOW: u64 = 1_800_000_000_000;
pub const MINUTE: &str = "Cache-Control: max-age=60\r\n";

pub struct Site {
    pub store: Store,
    pub settings: Arc<Settings>,
}

impl Site {
    pub fn new(bytes: u64, change: impl FnOnce(&mut Settings)) -> Self {
        Self::with(Store::new(bytes, Duration::from_secs(3600)), change)
    }

    pub fn with(store: Store, change: impl FnOnce(&mut Settings)) -> Self {
        let mut settings = Settings::default();
        change(&mut settings);
        Self { store, settings: Arc::new(settings) }
    }

    pub fn ask(&self, key: &str, head: &str, now: u64) -> Found {
        self.store.find(&Ask { method: "GET", key: key.as_bytes(), head: head.as_bytes().into(), settings: &self.settings }, now)
    }

    pub fn fetch(&self, key: &str, head: &str, now: u64) -> Fill {
        match self.ask(key, head, now) {
            Found::Fetch(fill) | Found::Renew { fill, .. } => fill,
            other => panic!("{key}: {}", kind(&other)),
        }
    }

    pub fn wait(&self, key: &str, now: u64) -> (Ticket, Calls) {
        let Found::Wait(mut ticket) = self.ask(key, "", now) else { panic!("{key}: no need to wait") };
        let calls = Calls::default();
        ticket.on_news(calls.hook());
        (ticket, calls)
    }

    /// Fetches a page and shows the answer to the store.
    pub fn put(&self, key: &str, request: &str, answer: &str, body: &[u8], now: u64) -> Option<Arc<Stored>> {
        complete(self.fetch(key, request, now), 200, answer, body, now)
    }
}

pub fn complete(mut fill: Fill, status: u16, answer: &str, body: &[u8], now: u64) -> Option<Arc<Stored>> {
    let kept = fill.head(status, answer.as_bytes(), now) && body.chunks(16_384).all(|piece| fill.piece(piece.into(), now));
    if kept { fill.commit(now) } else { None }
}

pub fn kind(found: &Found) -> &'static str {
    match found {
        Found::Fresh(_) => "fresh",
        Found::Stale(_) => "stale",
        Found::Renew { usable: true, .. } => "renew, usable",
        Found::Renew { .. } => "renew",
        Found::Fetch(_) => "fetch",
        Found::Wait(_) => "wait",
        Found::Behind(_) => "behind",
    }
}

#[derive(Clone, Default)]
pub struct Calls(Arc<AtomicUsize>);

impl Calls {
    pub fn hook(&self) -> impl Fn() + Send + 'static {
        let calls = self.0.clone();
        move || _ = calls.fetch_add(1, SeqCst)
    }

    pub fn count(&self) -> usize {
        self.0.load(SeqCst)
    }
}

pub struct Dice(pub u64);

impl Dice {
    pub fn roll(&mut self, sides: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % sides
    }
}
