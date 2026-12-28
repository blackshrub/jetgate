//! Checks that systemd can start the service again when the server that has taken over is lost. This is alone in its file, because the
//! whole process stands where systemd does: whoever loses its parent comes to it.
mod common;

use common::*;
use std::{
    io::{BufReader, Write},
    time::Duration,
};

#[test]
fn systemd_sees_at_once_that_the_new_server_is_lost() {
    // SAFETY: the call takes no pointer.
    assert_eq!(unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) }, 0);
    let application = Application::start();
    let app = application.address;
    let config = format!("example.org {{\nlisten 127.0.0.1:0\nrules off\nrespond 200 one\n/slow/* {{\napp {app}\n}}\n}}\n");
    let mut server = Server::launch(&config, &[], &[("NOTIFY_SOCKET", "@jetgate-test-where-nobody-listens")]);
    let mut waiting = server.connect();
    waiting.write_all(request("/", "").as_bytes()).unwrap();
    assert_eq!(next_answer(&mut BufReader::new(waiting.try_clone().unwrap())), (200, b"one".to_vec()));
    waiting.write_all(request("/slow/60000", "").as_bytes()).unwrap();
    let (is_done, said) = server.restart();
    assert!(is_done, "{said}");
    // The old one cannot go on any more after this, and only waits for its visitor.
    assert!(server.say("reload").0);
    server.signal(libc::SIGKILL);
    let (status, time) = server.ended();
    assert!(time < Duration::from_secs(20), "{status:?} after {time:?}");
    // The old one has left it to systemd to ask how the new one has ended. Otherwise that would look like an end that somebody wanted.
    let (number, mut status) = (server.number as i32, 0);
    // SAFETY: the status has room for what the kernel writes.
    assert_eq!(unsafe { libc::waitpid(number, &raw mut status, 0) }, number);
    assert!(libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGKILL, "{status}");
}
