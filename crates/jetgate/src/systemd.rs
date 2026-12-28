//! Tells systemd how the server is, if it wants to know.
use crate::clock;
use std::{
    env,
    os::{
        linux::net::SocketAddrExt,
        unix::net::{SocketAddr, UnixDatagram},
    },
    time::Duration,
};

/// Whether systemd has started the server, or somebody else who listens like it.
pub fn is_there() -> bool {
    env::var_os("NOTIFY_SOCKET").is_some()
}

/// Says something to whoever has started the server, if that is somebody who listens.
pub fn say(state: &str) {
    let Some(place) = env::var_os("NOTIFY_SOCKET").and_then(|place| place.into_string().ok()) else { return };
    let address = match place.strip_prefix('@') {
        Some(name) => SocketAddr::from_abstract_name(name),
        None => SocketAddr::from_pathname(&place),
    };
    // Whoever does not listen any more has nothing to miss.
    let _ = address.and_then(|address| UnixDatagram::unbound()?.send_to_addr(state.as_bytes(), &address));
}

/// From this on, systemd waits until it hears that the server is ready again.
pub fn say_reloading() {
    let now = clock::uptime();
    say(&format!("RELOADING=1\nMONOTONIC_USEC={}", now.as_micros()));
}

/// How often systemd wants to hear that the server is well, if it does. Twice as often is safe.
pub fn pulse() -> Option<Duration> {
    let time: u64 = env::var("WATCHDOG_USEC").ok()?.parse().ok()?;
    let is_meant = env::var("WATCHDOG_PID").map_or(true, |number| number == std::process::id().to_string());
    (is_meant && time > 0).then(|| Duration::from_micros(time / 2))
}
