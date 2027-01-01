//! Signals while services are stopped and started. Between the old web server and the new one nobody answers, so this program must not
//! end there: it goes on until one of the two serves the sites.
use std::sync::atomic::{AtomicU8, Ordering};

/// What a signal finds.
static WORK: AtomicU8 = AtomicU8::new(NOTHING);
const NOTHING: u8 = 0;
/// A move, which a stop takes back.
const MOVES: u8 = 1;
const STOPPED: u8 = 2;
/// The way back, which goes on to its end.
const RETURNS: u8 = 3;

/// Only a handler keeps the signals from the services that are started meanwhile: they would inherit that one is blocked or ignored.
extern "C" fn heard(signal: i32) {
    // Somebody has lost the connection, and maybe through the very server that was stopped. Nobody wants the move taken back.
    if signal == libc::SIGHUP {
        return;
    }
    let is_stop = WORK.compare_exchange(MOVES, STOPPED, Ordering::SeqCst, Ordering::SeqCst).is_ok();
    let text: &[u8] = match WORK.load(Ordering::SeqCst) {
        STOPPED if is_stop => b"\n  The move is taken back. Please wait until the sites answer again.\n",
        RETURNS => b"\n  Please wait until the sites answer again.\n",
        _ => return,
    };
    // SAFETY: a signal may do both at any time, and whoever was interrupted finds their own error again.
    unsafe {
        let error = *libc::__errno_location();
        libc::write(libc::STDOUT_FILENO, text.as_ptr().cast(), text.len());
        *libc::__errno_location() = error;
    }
}

fn hold(work: u8) {
    WORK.store(work, Ordering::SeqCst);
    for signal in [libc::SIGHUP, libc::SIGINT, libc::SIGQUIT, libc::SIGTERM] {
        // SAFETY: the function does only what a signal may do at any time.
        unsafe {
            // "nohup" has it ignored, and that stays so.
            if libc::signal(signal, heard as *const () as libc::sighandler_t) == libc::SIG_IGN {
                libc::signal(signal, libc::SIG_IGN);
            }
        }
    }
}

/// From now on a stop only leaves a mark, for whoever moves sites to look at.
pub fn during_a_move() {
    hold(MOVES);
}

/// From now on nothing stops this program.
pub fn during_the_way_back() {
    hold(RETURNS);
}

/// Whether somebody wants the move taken back.
pub fn is_stopped() -> bool {
    WORK.load(Ordering::SeqCst) == STOPPED
}

/// The sites have moved, and a stop comes too late from now on. False: one has come before.
pub fn is_settled() -> bool {
    WORK.compare_exchange(MOVES, NOTHING, Ordering::SeqCst, Ordering::SeqCst).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_stop_takes_a_move_back() {
        // SAFETY: the handler is set before each signal, or the signal is ignored.
        let send = |signal| assert_eq!(unsafe { libc::raise(signal) }, 0);
        // SAFETY: as above.
        unsafe { libc::signal(libc::SIGQUIT, libc::SIG_IGN) };
        during_a_move();
        send(libc::SIGHUP);
        send(libc::SIGQUIT);
        assert!(!is_stopped());
        send(libc::SIGINT);
        assert!(is_stopped() && !is_settled());
        during_a_move();
        assert!(is_settled());
        send(libc::SIGTERM);
        assert!(!is_stopped());
        during_the_way_back();
        send(libc::SIGTERM);
        assert!(!is_stopped());
    }
}
