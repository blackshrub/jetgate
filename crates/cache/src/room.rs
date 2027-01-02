//! The limit for all bytes. Whatever takes memory holds a `Room`, and gives it back when it is gone for good.
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// What a page costs besides its own bytes: the tables that lead to it, and what the allocator adds to each part.
pub const PAGE: u64 = 688;
/// The same for a piece of a body.
pub const PIECE: u64 = 64;

#[derive(Debug)]
pub struct Budget {
    limit: AtomicU64,
    used: AtomicU64,
    /// Taken by pages that nobody has asked for a second time.
    pub(crate) newcomers: AtomicU64,
}

/// Some of the bytes. They are free again when it is dropped.
#[derive(Debug)]
pub struct Room {
    budget: Arc<Budget>,
    bytes: AtomicU64,
}

impl Budget {
    pub fn new(limit: u64) -> Arc<Self> {
        Self::with_used(limit, 0)
    }

    pub(crate) fn with_used(limit: u64, used: u64) -> Arc<Self> {
        Arc::new(Self { limit: AtomicU64::new(limit), used: AtomicU64::new(used), newcomers: AtomicU64::new(0) })
    }

    pub fn used(&self) -> u64 {
        self.used.load(Relaxed)
    }

    pub fn limit(&self) -> u64 {
        self.limit.load(Relaxed)
    }

    /// What is in use already stays, also if that is more.
    pub fn change(&self, limit: u64) {
        self.limit.store(limit, Relaxed);
    }

    /// None: that would be more than the limit.
    pub fn take(self: &Arc<Self>, bytes: u64) -> Option<Room> {
        let limit = self.limit();
        let more = |used: u64| used.checked_add(bytes).filter(|sum| *sum <= limit);
        self.used.fetch_update(Relaxed, Relaxed, more).ok()?;
        Some(Room { budget: self.clone(), bytes: AtomicU64::new(bytes) })
    }
}

impl Room {
    pub fn bytes(&self) -> u64 {
        self.bytes.load(Relaxed)
    }

    pub fn join(&self, mut other: Room) {
        self.bytes.fetch_add(std::mem::take(other.bytes.get_mut()), Relaxed);
    }

    /// Gives back all but this much.
    pub fn shrink(&self, bytes: u64) {
        let before = self.bytes.fetch_min(bytes, Relaxed);
        self.budget.used.fetch_sub(before.saturating_sub(bytes), Relaxed);
    }
}

impl Drop for Room {
    fn drop(&mut self) {
        self.budget.used.fetch_sub(self.bytes(), Relaxed);
    }
}
