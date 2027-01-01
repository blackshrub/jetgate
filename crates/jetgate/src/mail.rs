//! Has a worker do something. Any thread can write to it, also one that has no ring.
use crate::{
    faults,
    runtime::{Ask, Keep, here},
};
use std::{
    fs::File,
    io::{self, Read, Write},
    mem,
    os::fd::{AsRawFd, FromRawFd},
    sync::{Mutex, PoisonError},
};

type Letter = Box<dyn FnOnce() + Send>;

pub struct Mailbox {
    letters: Mutex<Vec<Letter>>,
    /// Can be read as soon as somebody has written.
    bell: File,
}

impl Mailbox {
    pub fn new() -> io::Result<Self> {
        // SAFETY: the call takes no pointer, and what it opens belongs to nobody else.
        let bell = match unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) } {
            // SAFETY: it was just opened, and nobody else has it.
            bell @ 0.. => unsafe { File::from_raw_fd(bell) },
            _ => return Err(io::Error::last_os_error()),
        };
        Ok(Self { letters: Mutex::default(), bell })
    }

    pub fn put(&self, letter: impl FnOnce() + Send + 'static) {
        self.letters.lock().unwrap_or_else(PoisonError::into_inner).push(Box::new(letter));
        // It only fails if it has been rung more often than anybody can count.
        let _ = (&self.bell).write(&1u64.to_ne_bytes());
    }

    /// Does what the letters say, one after the other, for as long as the worker runs.
    pub async fn read(&self) {
        loop {
            // Silence first, so that whatever comes from now on rings again.
            let _ = (&self.bell).read(&mut [0; 8]);
            let letters = mem::take(&mut *self.letters.lock().unwrap_or_else(PoisonError::into_inner));
            letters.into_iter().for_each(|letter| _ = faults::only(letter));
            let _ = here().ask(Ask::Ready { descriptor: self.bell.as_raw_fd(), events: libc::POLLIN }, Keep::Nothing).once().await;
        }
    }
}
