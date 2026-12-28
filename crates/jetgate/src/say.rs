//! What the server says while it runs: lines for people, or one line of JSON for each message, for programs that collect logs.
use crate::{clock, log::escape};
use std::{
    io::{self, Write},
    sync::atomic::{AtomicBool, Ordering::Relaxed},
};

static IS_JSON: AtomicBool = AtomicBool::new(false);

/// How messages are written from now on. Until a configuration says it, they are for people.
pub fn as_json(is_json: bool) {
    IS_JSON.store(is_json, Relaxed);
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Level {
    /// All is well.
    Info,
    /// It goes on, but somebody should know.
    Warning,
    /// Something did not work.
    Error,
}

/// Writes a message. `more` stands in the text as well, and has a place of its own in JSON.
pub fn write(level: Level, text: &str, more: &[(&str, &[u8])]) {
    let mut out = Vec::with_capacity(text.len() + 128);
    if IS_JSON.load(Relaxed) {
        add_json(level, text, more, clock::since_1970(), &mut out);
    } else {
        out.extend_from_slice(text.trim_end_matches('\n').as_bytes());
        out.push(b'\n');
    }
    // A log that cannot be written must not stop the server.
    let _ = io::stderr().write_all(&out);
}

fn add_json(level: Level, text: &str, more: &[(&str, &[u8])], now: u64, out: &mut Vec<u8>) {
    let level = match level {
        Level::Info => "info",
        Level::Warning => "warning",
        Level::Error => "error",
    };
    let _ = write!(out, "{{\"time\":\"{}\",\"level\":\"{level}\"", clock::iso(now));
    for (name, value) in more.iter().filter(|(_, value)| !value.is_empty()).chain([&("text", text.trim_end().as_bytes())]) {
        let _ = write!(out, ",\"{name}\":\"");
        escape(value, true, out);
        out.push(b'"');
    }
    out.extend_from_slice(b"}\n");
}

macro_rules! info {
    ($($text:tt)*) => { $crate::say::write($crate::say::Level::Info, &format!($($text)*), &[]) };
}
macro_rules! warning {
    ($($text:tt)*) => { $crate::say::write($crate::say::Level::Warning, &format!($($text)*), &[]) };
}
macro_rules! error {
    ($($text:tt)*) => { $crate::say::write($crate::say::Level::Error, &format!($($text)*), &[]) };
}
pub(crate) use {error, info, warning};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_message_is_one_line_of_json() {
        let mut out = Vec::new();
        let more: [(&str, &[u8]); 3] = [("client", b"192.0.2.7"), ("site", b"a\"b\\\n"), ("request", b"")];
        add_json(Level::Warning, "two\nlines \u{e9}\n", &more, 1_798_426_800_123, &mut out);
        let wanted = "{\"time\":\"2026-12-28T03:00:00.123Z\",\"level\":\"warning\",\"client\":\"192.0.2.7\",\"site\":\"a\\\"b\\\\\\n\",\"text\":\"two\\nlines \u{e9}\"}\n";
        assert_eq!(String::from_utf8(out).unwrap(), wanted);
    }
}
