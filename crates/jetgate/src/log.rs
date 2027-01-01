//! Writes down who has asked for what.
use crate::{known::Known, links, say};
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
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
    },
};

/// Lines are written together once there is so much of them, and at least every second.
const TOGETHER: usize = 32 * 1024;

/// Who may read a log: everybody, as far as the system lets new files be read.
pub const USUAL: u32 = 0o666;

/// Lines of all logs that could not be written.
static ALL_LOST: AtomicU64 = AtomicU64::new(0);

pub fn lost() -> u64 {
    ALL_LOST.load(Relaxed)
}

pub struct Log {
    path: PathBuf,
    format: Text,
    /// Those who write to the same place share it, also from one configuration to the next.
    file: Arc<File>,
    /// Shared like the file.
    lost: Arc<Lost>,
    is_json: bool,
    /// Who may read a new file, and write there.
    mode: u32,
    /// Why the file with this name was not opened, and what to do.
    pub note: Option<String>,
}

/// What a file has not taken, for all who write there.
#[derive(Default)]
struct Lost {
    /// Lines since the last ones that were written. 0 while all goes well.
    lines: AtomicU64,
    /// Whether the file ends in the middle of a line.
    is_cut: AtomicBool,
    /// Whether no file was ever opened.
    is_closed: AtomicBool,
}

impl Log {
    /// Opens a log. Whoever writes to the same one already goes on in the new file with this name, if there is a new one.
    ///
    /// Its folder may belong to the owner of one site, and the others want to go on. So if a server that starts cannot open it, or one that
    /// runs cannot open what it has had until now, a note says why, and nothing else stops. A log that is new to a server that runs has to
    /// be right.
    pub fn open(path: PathBuf, format: Text, mode: u32, before: Option<&[Self]>) -> io::Result<Self> {
        let is_json = matches!(format.0.first(), Some(Piece::Fixed(text)) if text.starts_with('{'));
        let (file, lost) = match before.unwrap_or_default().iter().find(|log| log.path == path) {
            Some(log) => (log.file.clone(), log.lost.clone()),
            None if before.is_some() => {
                return Ok(Self { file: Arc::new(open(&path, mode)?), lost: Arc::default(), path, format, is_json, mode, note: None });
            }
            // Nobody can write into what is only open for reading, so each line counts as lost.
            None => (Arc::new(File::open("/dev/null")?), Arc::new(Lost { is_closed: true.into(), ..Lost::default() })),
        };
        let mut log = Self { path, format, file, lost, is_json, mode, note: None };
        log.note = log.reopen().err();
        Ok(log)
    }

    /// Goes on in the file that has this name now. The old one was moved away, and somebody wants to pack it. Otherwise says why not.
    pub fn reopen(&self) -> Result<(), String> {
        let done = open(&self.path, self.mode).and_then(|new| {
            // SAFETY: both are open. Whoever writes right now is done with one of them or the other.
            match unsafe { libc::dup3(new.as_raw_fd(), self.file.as_raw_fd(), libc::O_CLOEXEC) } {
                0.. => Ok(()),
                _ => Err(io::Error::last_os_error()),
            }
        });
        done.map(|()| self.lost.is_closed.store(false, Relaxed)).map_err(|e| {
            let meanwhile = if self.is_closed() { "its lines are lost" } else { "it goes on in the old file" };
            format!("{}. Then run: jetgate reload. Until then, {meanwhile}", trouble(&self.path, &e))
        })
    }

    /// Whether there is no file, because it could not be opened.
    pub fn is_closed(&self) -> bool {
        self.lost.is_closed.load(Relaxed)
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
    links::open_to_write(path, libc::O_WRONLY | libc::O_APPEND | libc::O_CREAT, mode)
}

/// Whether a file can be written, without creating it.
pub fn can_write(path: &Path) -> io::Result<()> {
    match links::open_to_write(path, libc::O_WRONLY | libc::O_APPEND, 0) {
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
        _ => {
            let error = io::Error::last_os_error();
            // Linux before version 5.8 answers for the real user of a thread, and a worker has another one. A file without a name shows it.
            let file = File::options().write(true).custom_flags(libc::O_TMPFILE).open(path.parent().unwrap_or(path));
            file.map(|_| ()).map_err(|_| error)
        }
    }
}

/// What to say about a log that cannot be written.
pub fn trouble(path: &Path, error: &io::Error) -> String {
    let cure = match (error.kind(), path.parent()) {
        (io::ErrorKind::NotFound, Some(folder)) => format!("Make its folder first: mkdir -p {}", folder.display()),
        (io::ErrorKind::IsADirectory, _) => "Remove the folder with this name, or write another path".to_owned(),
        // The kernel says "No such device or address".
        _ if error.raw_os_error() == Some(libc::ENXIO) => {
            return format!(
                "the log {} cannot be written: it is a pipe that nobody reads. Start the program that reads it first, or remove the pipe",
                path.display()
            );
        }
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
                let value = match piece {
                    Piece::Fixed(text) => {
                        line.extend_from_slice(text.as_bytes());
                        continue;
                    }
                    Piece::Value(value) => value,
                };
                let from = line.len();
                known.value(value, line);
                if line.len() == from {
                    if !log.is_json && !known.present(value) {
                        line.push(b'-');
                    }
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

/// Writes these lines. What the file does not take is lost: a full disk must not stop the server.
fn write(lines: &mut Vec<u8>, log: &Log) {
    let Log { path, file, lost, .. } = log;
    // Other workers write at the same time. Lines that are written end only the trouble that was there before them.
    let (was_failing, was_cut) = (lost.lines.load(Relaxed) > 0, lost.is_cut.load(Relaxed));
    // The line that was cut off gets its end first, unless somebody has emptied the file or begun a new one.
    let is_empty = || file.metadata().is_ok_and(|about| about.is_file() && about.len() == 0);
    let added = usize::from(was_cut && !is_empty());
    if added > 0 {
        lines.insert(0, b'\n');
    }
    match write_most(file, lines) {
        (_, None) => {
            if was_cut {
                lost.is_cut.store(false, Relaxed);
            }
            let number = if was_failing { lost.lines.swap(0, Relaxed) } else { 0 };
            if number > 0 {
                say::info!("the log {} is written again. Lines lost: {number}", path.display());
            }
        }
        (written, Some(why)) => {
            if written > 0 {
                lost.is_cut.store(lines[written - 1] != b'\n', Relaxed);
            }
            let number = lines[written.max(added)..].iter().filter(|&&c| c == b'\n').count() as u64;
            ALL_LOST.fetch_add(number, Relaxed);
            // One that is closed was named at the start.
            if lost.lines.fetch_add(number, Relaxed) == 0 && !log.is_closed() {
                say::error!("the log {} cannot be written, so its lines are lost: {why}", path.display());
            }
        }
    }
    lines.clear();
}

/// Writes as much as the file takes. Says how many bytes that was, and what has stopped it.
fn write_most(mut file: &File, lines: &[u8]) -> (usize, Option<io::Error>) {
    let mut written = 0;
    while written < lines.len() {
        match file.write(&lines[written..]) {
            Ok(0) => return (written, Some(io::ErrorKind::WriteZero.into())),
            Ok(more) => written += more,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return (written, Some(e)),
        }
    }
    (written, None)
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

/// A message in which a visitor may have a say. It stays one line, and no sign in it is a command for a terminal or turns the text around.
pub fn one_line(text: String) -> String {
    let is_hidden = |c: char| c.is_control() || matches!(c, '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
    if !text.contains(is_hidden) {
        return text;
    }
    text.chars().map(|c| if is_hidden(c) { format!("\\u{:04x}", c as u32) } else { c.to_string() }).collect()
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
    fn a_message_stays_one_line() {
        let text = "The page /a\nlistening\u{1b}[2J\u{202e}\u{9b}: caf\u{e9}".to_owned();
        assert_eq!(one_line(text), "The page /a\\u000alistening\\u001b[2J\\u202e\\u009b: caf\u{e9}");
    }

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
