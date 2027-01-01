//! The parts of jetgate that Loom tries, and what they need around them.
#![allow(dead_code, clippy::all)]

/// What `std::sync` has, with everything in it that Loom has to watch.
mod sync {
    use loom::sync::atomic::{
        AtomicBool,
        Ordering::{Acquire, Release},
    };
    pub use loom::sync::*;
    pub use std::sync::PoisonError;

    /// Loom has none. It tries another order only where it sees two threads at the same thing, so this one shows it each look.
    pub struct OnceLock<T> {
        is_set: AtomicBool,
        value: std::sync::OnceLock<T>,
    }

    impl<T> Default for OnceLock<T> {
        fn default() -> Self {
            Self { is_set: AtomicBool::new(false), value: std::sync::OnceLock::new() }
        }
    }

    impl<T> OnceLock<T> {
        pub fn get(&self) -> Option<&T> {
            self.is_set.load(Acquire).then(|| self.value.get()).flatten()
        }

        pub fn set(&self, value: T) -> Result<(), T> {
            let done = self.value.set(value);
            self.is_set.store(true, Release);
            done
        }
    }
}

mod room {
    pub struct Room;
    impl Room {
        pub fn shrink(&mut self, _: u64) {}
    }
}

mod carry {
    pub struct News(pub u32);
}

pub mod forms {
    pub use crate::room::Room as Memory;
    include!(concat!(env!("OUT_DIR"), "/forms.rs"));
}

pub mod watch {
    pub use crate::carry::News as Event;
    include!(concat!(env!("OUT_DIR"), "/watch.rs"));
}

pub mod answers {
    use crate::sync::{
        Arc, PoisonError, RwLock,
        atomic::{AtomicUsize, Ordering},
    };
    use std::collections::{HashMap, VecDeque};
    pub struct CertifiedKey;
    include!(concat!(env!("OUT_DIR"), "/answers.rs"));
    impl Answers {
        pub fn add(&self, token: &str) {
            self.add_token(token, format!("{token}.key"));
        }
        pub fn take_out(&self, token: &str) {
            self.remove(&[token.to_owned()], &[]);
        }
    }
}
