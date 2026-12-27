//! Work that can wait, and that nobody else should notice.
use crate::net;
use std::{
    sync::{OnceLock, mpsc},
    thread,
};

pub type Job = Box<dyn FnOnce() + Send>;

/// More jobs than this are not worth waiting for.
const MOST: usize = 256;

/// A thread that does one job after the other. It begins with the first one.
pub struct Later {
    name: &'static str,
    /// How much it lets others go first, from 0 to 19.
    nice: i32,
    jobs: OnceLock<mpsc::SyncSender<Job>>,
}

impl Later {
    pub const fn new(name: &'static str, nice: i32) -> Self {
        Self { name, nice, jobs: OnceLock::new() }
    }

    /// Says whether the job will be done. It is not if there is too much to do already.
    pub fn add(&self, job: Job) -> bool {
        self.jobs.get_or_init(|| self.begin()).try_send(job).is_ok()
    }

    fn begin(&self) -> mpsc::SyncSender<Job> {
        let (sender, jobs) = mpsc::sync_channel::<Job>(MOST);
        let nice = self.nice;
        let work = move || {
            // A worker has started it, which may have a core of its own that it needs for its visitors.
            net::stay_on(net::cores());
            // SAFETY: this only changes how often this thread gets a processor.
            unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, nice) };
            jobs.into_iter().for_each(|job| job());
        };
        // Without a thread every job is refused.
        let _ = thread::Builder::new().name(self.name.to_owned()).spawn(work);
        sender
    }
}
