//! Writes down who has asked for what.
use crate::known::Known;
use config::value::{Piece, Text};
use std::{
    cell::RefCell,
    ffi::CString,
    fs::File,
    io::{self, Write},
    os::{
        fd::AsRawFd,
        unix::{ffi::OsStrExt, fs::OpenOptionsExt},
    },
    path::{Path, PathBuf},
    sync::Arc,
};

/// Lines are written together once there is so much of them, and at least every second.
const TOGETHER: usize = 32 * 1024;

/// Who may read a log: everybody, as far as the system lets new files be read.
pub const USUAL: u32 = 0o666;

pub struct Log {
    path: PathBuf,
    format: Text,
    /// Those who write to the same place share it, also from one configuration to the next.
    file: Arc<File>,
    is_json: bool,
    /// Who may read a new file, and write there.
    mode: u32,
}

impl Log {
    /// Opens a log. Whoever writes to the same one already goes on in the new file with this name, if there is a new one.
    pub fn open(path: PathBuf, format: Text, mode: u32, before: &[Self]) -> io::Result<Self> {
        let is_json = matches!(format.0.first(), Some(Piece::Fixed(text)) if text.starts_with('{'));
        let file = match before.iter().find(|log| log.path == path) {
            Some(log) => {
                log.reopen()?;
                log.file.clone()
            }
            None => Arc::new(open(&path, mode)?),
        };
        Ok(Self { path, format, file, is_json, mode })
    }

    /// Goes on in the file that has this name now. The old one was moved away, and somebody wants to pack it.
    pub fn reopen(&self) -> io::Result<()> {
        let new = open(&self.path, self.mode)?;
        // SAFETY: both are open. Whoever writes right now is done with one of them or the other.
        match unsafe { libc::dup3(new.as_raw_fd(), self.file.as_raw_fd(), libc::O_CLOEXEC) } {
            0.. => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The file, for another thread that writes there later.
    pub fn file(&self) -> Arc<File> {
        self.file.clone()
    }
}

pub fn open(path: &Path, mode: u32) -> io::Result<File> {
    File::options().append(true).create(true).mode(mode).open(path)
}

/// Whether a file can be written, without creating it.
pub fn can_write(path: &Path) -> io::Result<()> {
    match File::options().append(true).open(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => can_create(path),
        other => other.map(|_| ()),
    }
}

/// Whether the folder of this file takes new ones.
pub fn can_create(path: &Path) -> io::Result<()> {
    let folder = CString::new(path.parent().unwrap_or(path).as_os_str().as_bytes())?;
    // SAFETY: the text ends with a zero, and lives until the call is over.
    match unsafe { libc::faccessat(libc::AT_FDCWD, folder.as_ptr(), libc::W_OK | libc::X_OK, libc::AT_EACCESS) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// What to say about a log that cannot be written.
pub fn trouble(path: &Path, error: &io::Error) -> String {
    let cure = match (error.kind(), path.parent()) {
        (io::ErrorKind::NotFound, Some(folder)) => format!("Make its folder first: mkdir -p {}", folder.display()),
        _ => "Let the user that runs jetgate write there, or write another path".to_owned(),
    };
    format!("the log {} cannot be written: {error}. {cure}", path.display())
}

/// What a worker has not written yet, for each log.
#[derive(Default)]
pub struct Lines(RefCell<Vec<Vec<u8>>>);

impl Lines {
    pub fn add(&self, known: &Known, number: usize, log: &Log) {
        self.add_with(number, log, |line| {
            for piece in &log.format.0 {
                if let Piece::Fixed(text) = piece {
                    line.extend_from_slice(text.as_bytes());
                    continue;
                }
                let from = line.len();
                known.fill(&Text(vec![piece.clone()]), line);
                if line.len() == from {
                    line.extend_from_slice(if log.is_json { b"" } else { b"-" });
                } else if line[from..].iter().any(|&c| is_odd(c)) {
                    let value = line.split_off(from);
                    escape(&value, log.is_json, line);
                }
            }
            line.push(b'\n');
        });
    }

    /// Adds what somebody else writes, with the end of its line.
    pub fn add_with(&self, number: usize, log: &Log, add: impl FnOnce(&mut Vec<u8>)) {
        let mut lines = self.0.borrow_mut();
        if lines.len() <= number {
            lines.resize(number + 1, Vec::new());
        }
        let line = &mut lines[number];
        add(line);
        if line.len() > TOGETHER {
            write(line, log);
        }
    }

    /// Writes everything that is there.
    pub fn flush(&self, logs: &[Log]) {
        let mut lines = self.0.borrow_mut();
        lines.iter_mut().zip(logs).filter(|(line, _)| !line.is_empty()).for_each(|(line, log)| write(line, log));
    }
}

fn write(lines: &mut Vec<u8>, log: &Log) {
    // A full disk must not stop the server.
    let _ = (&*log.file).write_all(lines);
    lines.clear();
}

fn is_odd(c: u8) -> bool {
    !(b' '..0x7f).contains(&c) || c == b'"' || c == b'\\'
}

/// Nobody can end a line or a value with what they have sent.
pub fn escape(value: &[u8], is_json: bool, out: &mut Vec<u8>) {
    if !is_json {
        for &c in value {
            if is_odd(c) {
                let _ = write!(out, "\\x{c:02X}");
            } else {
                out.push(c);
            }
        }
        return;
    }
    for c in String::from_utf8_lossy(value).chars() {
        let _ = match c {
            '"' | '\\' => write!(out, "\\{c}"),
            '\n' => write!(out, "\\n"),
            '\r' => write!(out, "\\r"),
            '\t' => write!(out, "\\t"),
            c if c.is_control() => write!(out, "\\u{:04x}", c as u32),
            c => write!(out, "{c}"),
        };
    }
}

/// Writes one word of a line for people. What a visitor has sent can neither end the word or the line, nor fill the journal.
pub fn word(value: &[u8], out: &mut Vec<u8>) {
    const LONGEST: usize = 200;
    if value.is_empty() {
        out.push(b'-');
    }
    for &c in value.iter().take(LONGEST) {
        if is_odd(c) || c == b' ' {
            let _ = write!(out, "\\x{c:02X}");
        } else {
            out.push(c);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_word_ends_neither_itself_nor_its_line() {
        let written = |value: &[u8]| {
            let mut out = Vec::new();
            word(value, &mut out);
            String::from_utf8(out).unwrap()
        };
        assert_eq!(written(b"/a\nfirewall: \"b\"\\\xe9"), r"/a\x0Afirewall:\x20\x22b\x22\x5C\xE9");
        assert_eq!(written(&[b'a'; 201]), "a".repeat(200));
        assert_eq!(written(b""), "-");
    }

    #[test]
    fn escapes_what_was_sent() {
        let escaped = |text: &str, is_json| {
            let mut out = Vec::new();
            escape(text.as_bytes(), is_json, &mut out);
            String::from_utf8(out).unwrap()
        };
        assert_eq!(escaped("a\"b\\\nc", false), r"a\x22b\x5C\x0Ac");
        assert_eq!(escaped("a\"b\\\nc\u{1}é", true), r#"a\"b\\\nc\u0001é"#);
    }
}
