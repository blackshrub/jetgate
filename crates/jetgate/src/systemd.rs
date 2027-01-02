//! Tells systemd how the server is, if it wants to know.
use crate::{clock, guard};
use std::{
    env,
    ffi::OsStr,
    io,
    os::{
        linux::net::SocketAddrExt,
        unix::{
            ffi::OsStrExt,
            net::{SocketAddr, UnixDatagram},
        },
    },
    time::Duration,
};

/// So long a message waits for its place. Who has the socket open and reads nothing must not stop the commands.
const PATIENCE: Duration = Duration::from_secs(2);

/// Whether systemd has started the server, or somebody else who listens like it.
pub fn is_there() -> bool {
    env::var_os("NOTIFY_SOCKET").is_some()
}

/// Says something to whoever has started the server, if that is somebody who listens.
pub fn say(state: &str) {
    if guard::is_there() && is_there() {
        return guard::say(state);
    }
    say_here(state);
}

/// The same from this process itself. systemd may listen to one process only.
pub fn say_here(state: &str) {
    let Some(place) = env::var_os("NOTIFY_SOCKET") else { return };
    // Whoever does not listen any more has nothing to miss.
    let _ = address(&place).and_then(|address| {
        let mouth = UnixDatagram::unbound()?;
        mouth.set_write_timeout(Some(PATIENCE))?;
        mouth.send_to_addr(state.as_bytes(), &address)
    });
}

fn address(place: &OsStr) -> io::Result<SocketAddr> {
    match place.as_bytes().strip_prefix(b"@") {
        Some(name) => SocketAddr::from_abstract_name(name),
        None => SocketAddr::from_pathname(place),
    }
}

/// From this on, systemd waits until it hears that the server is ready again.
pub fn say_reloading() {
    let now = clock::uptime();
    say(&format!("RELOADING=1\nMONOTONIC_USEC={}", now.as_micros()));
}

/// How often systemd wants to hear that the server is well, if it does. Twice as often is safe.
pub fn pulse() -> Option<Duration> {
    let time: u64 = env::var("WATCHDOG_USEC").ok()?.parse().ok()?;
    let is_meant = env::var("WATCHDOG_PID").map_or(true, |number| number == guard::number().to_string());
    (is_meant && time > 0).then(|| Duration::from_micros(time / 2))
}

#[test]
fn notification_socket_names_need_not_be_utf8() {
    let path = OsStr::from_bytes(b"/run/jetgate-\xff.sock");
    assert_eq!(address(path).unwrap().as_pathname().unwrap().as_os_str(), path);
    let name = OsStr::from_bytes(b"@jetgate-\xff");
    assert_eq!(address(name).unwrap().as_abstract_name(), Some(&b"jetgate-\xff"[..]));
}
