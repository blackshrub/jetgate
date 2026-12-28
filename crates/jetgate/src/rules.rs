//! The thread that looks after the OWASP rules of the server: it fetches new ones and ends their trial.
use crate::{
    certificates::{Running, roots, state},
    clock,
    exchange::DISAGREED,
    say,
    setup::Live,
};
use certificates::{Client, Control};
use rules::{
    Source,
    update::{Now, Updates, first_wait},
};
use std::{
    path,
    sync::{Arc, OnceLock, atomic::Ordering},
    thread,
    time::{Duration, Instant},
};

/// With this signal the server hears that other rules are to be used from now on.
pub const NEWS: i32 = libc::SIGURG;
/// So often it looks whether something is due.
const PAUSE: Duration = Duration::from_secs(10 * 60);

/// Starts the thread, if a site uses these rules. The one from `before` has to end first, because both write to the same folder.
pub fn start(live: &Live, before: Option<Running>) -> Option<Running> {
    /// When the server has started, and after how many seconds it may ask for new rules.
    static START: OnceLock<(Instant, u64)> = OnceLock::new();
    before.iter().for_each(Running::stop);
    let &(started, wait) = START.get_or_init(|| (Instant::now(), first_wait()));
    let loaded = live.owasp.clone()?;
    // Then nobody is asked, but a trial that has begun still comes to its end.
    let is_off = live.config.keeps_rules;
    if is_off && loaded.state.trial.is_none() && loaded.failed.is_none() {
        return None;
    }
    let control = Arc::<Control>::default();
    let client = Client::new(&roots(), control.clone()).map_err(|why| say::warning!("New OWASP rules cannot be fetched. {why}")).ok()?;
    let folder = state().join("rules");
    let folder = path::absolute(&folder).unwrap_or(folder);
    let wait = if is_off { u64::MAX } else { wait };
    let mut updates = Updates { loaded, folder, source: Source::default(), client, wait, quiet: 0 };
    let own = control.clone();
    let thread = thread::spawn(move || {
        // A server that runs only for a moment does nothing here.
        let mut pause = if before.is_none() { PAUSE } else { Duration::ZERO };
        before.into_iter().for_each(|before| _ = before.thread.join());
        while !own.wait(pause) {
            let now = Now { since_1970: clock::since_1970() / 1000, since_start: started.elapsed().as_secs() };
            let is_new = updates.look(now, DISAGREED.swap(0, Ordering::Relaxed), &mut |text| say::info!("{text}"));
            if is_new {
                // SAFETY: the server waits for this signal, and whoever does not know it ignores it.
                unsafe { libc::kill(libc::getpid(), NEWS) };
            }
            // It is still this thread after an hour only if something was in the way.
            pause = if is_new { 6 * PAUSE } else { PAUSE };
        }
    });
    Some(Running { control, thread })
}
