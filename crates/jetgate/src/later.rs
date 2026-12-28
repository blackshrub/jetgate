//! Work that can wait, and that nobody else should notice.
use crate::{
    faults, net,
    runtime::{self, here},
    server,
};
use std::{
    io::{self, ErrorKind},
    sync::{Arc, Mutex, OnceLock, PoisonError, mpsc},
    thread,
    time::Duration,
};

pub type Job = Box<dyn FnOnce() + Send>;

/// More jobs than this are not worth waiting for.
const MOST: usize = 256;

/// How much this thread lets others go first from now on, from 0 to 19.
pub fn let_others_go_first(nice: i32) {
    // SAFETY: this only changes how often this thread gets a processor.
    unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, nice) };
}

/// A thread that does one job after the other, or several that share the jobs. They begin with the first one.
pub struct Later {
    name: &'static str,
    /// How much it lets others go first, from 0 to 19.
    nice: i32,
    /// Half of the cores may work at the same time.
    is_wide: bool,
    jobs: OnceLock<mpsc::SyncSender<Job>>,
}

impl Later {
    pub const fn new(name: &'static str, nice: i32) -> Self {
        Self { name, nice, is_wide: false, jobs: OnceLock::new() }
    }

    pub const fn wide(name: &'static str, nice: i32) -> Self {
        Self { name, nice, is_wide: true, jobs: OnceLock::new() }
    }

    /// Says whether the job will be done. It is not if there is too much to do already.
    pub fn add(&self, job: Job) -> bool {
        self.jobs.get_or_init(|| self.begin()).try_send(job).is_ok()
    }

    /// Does something that waits, and gives back what has come of it. Without a time it may take as long as it needs. Whoever does not
    /// wait for it any more does not stop it.
    pub async fn run<T: Send + 'static>(&self, time: Option<Duration>, work: impl FnOnce() -> T + Send + 'static) -> io::Result<T> {
        let (worker, shared) = server::place().ok_or(ErrorKind::NotFound)?;
        let ((call, make), done) = (runtime::call(), Arc::new(Mutex::new(None)));
        let theirs = done.clone();
        let job = move || {
            let result = work();
            *theirs.lock().unwrap_or_else(PoisonError::into_inner) = Some(result);
            // Only the worker itself can wake its tasks.
            shared.tell(worker, make);
        };
        if !self.add(Box::new(job)) {
            return Err(io::Error::other("there is too much to do already"));
        }
        match time {
            Some(time) => here().limit(time),
            None => here().unlimited(),
        }
        call.wait().await?;
        done.lock().unwrap_or_else(PoisonError::into_inner).take().ok_or_else(|| ErrorKind::TimedOut.into())
    }

    fn begin(&self) -> mpsc::SyncSender<Job> {
        let (sender, jobs) = mpsc::sync_channel::<Job>(MOST);
        let (jobs, nice) = (Arc::new(Mutex::new(jobs)), self.nice);
        let work = move || {
            // A worker has started it, which may have a core of its own that it needs for its visitors.
            net::stay_on(net::cores());
            let_others_go_first(nice);
            loop {
                // Whoever has a job lets the next one wait for another.
                let job = jobs.lock().unwrap_or_else(PoisonError::into_inner).recv();
                let Ok(job) = job else { return };
                faults::only(job);
            }
        };
        let threads = if self.is_wide { (net::cores().len() / 2).max(1) } else { 1 };
        for work in std::iter::repeat_n(work, threads) {
            // Without a thread every job is refused.
            let _ = thread::Builder::new().name(self.name.to_owned()).spawn(work);
        }
        sender
    }
}
