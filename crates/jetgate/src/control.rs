//! The way from a command to the server that runs. It is a local socket with a name and no file, so nothing is left behind, and it works
//! where nothing can be written.
use crate::rights;
use std::{
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    os::{
        fd::{AsRawFd, RawFd},
        linux::net::SocketAddrExt,
        unix::net::{SocketAddr, UnixListener, UnixStream},
    },
    process,
    time::Duration,
};

/// The name is this, the number of the process, and where that number counts.
const NAME: &str = "jetgate/";
/// How long the other side may take for a line.
const PATIENCE: Duration = Duration::from_secs(5);

/// The longest line, which may name a page.
const LONGEST: u64 = 100_000;

/// What a command says to find out which server this is.
pub const WHO: &str = "who";

/// Where the server hears commands.
pub struct Control(UnixListener);

/// A command that waits for an answer.
pub struct Call {
    pub word: String,
    stream: UnixStream,
}

/// Containers can share the network and with it these names, but each one numbers its processes by itself.
fn ending() -> String {
    let home = fs::read_link("/proc/self/ns/pid").unwrap_or_default();
    let number: String = home.to_string_lossy().chars().filter(char::is_ascii_digit).collect();
    format!("/{number}")
}

impl Control {
    pub fn open() -> io::Result<Self> {
        let name = format!("{NAME}{}{}", process::id(), ending());
        let listener = UnixListener::bind_addr(&SocketAddr::from_abstract_name(name)?)?;
        listener.set_nonblocking(true)?;
        Ok(Self(listener))
    }

    pub fn number(&self) -> RawFd {
        self.0.as_raw_fd()
    }

    /// The next command, if one is there from somebody who may give it.
    pub fn next(&self) -> Option<Call> {
        loop {
            let (stream, _) = self.0.accept().ok()?;
            let word = || -> io::Result<String> {
                stream.set_nonblocking(false)?;
                stream.set_read_timeout(Some(PATIENCE))?;
                stream.set_write_timeout(Some(PATIENCE))?;
                let mut word = String::new();
                BufReader::new(&stream).take(LONGEST).read_line(&mut word)?;
                Ok(word.trim().to_owned())
            };
            if !rights::other_end(&stream).is_ok_and(|who| who.uid == 0 || rights::is_own(who.uid)) {
                let _ = (&stream).write_all(b"no\nThis server belongs to somebody else. Say it as that user, or with sudo.\n");
            } else if let Ok(word) = word() {
                return Some(Call { word, stream });
            }
        }
    }
}

impl Call {
    /// Says how it went. Whoever has asked may have left.
    pub fn answer(mut self, result: &Result<String, String>) {
        let (word, Ok(text) | Err(text)) = (if result.is_ok() { "yes" } else { "no" }, result);
        let _ = self.stream.write_all(format!("{word}\n{text}").as_bytes());
    }

    /// Says that all is over. Whoever has asked hears the end of it when the process is gone.
    pub fn answer_at_the_end(self, text: &str) {
        let _ = (&self.stream).write_all(format!("yes\n{text}").as_bytes());
        std::mem::forget(self);
    }
}

/// A server that runs on this machine.
pub struct Server {
    name: String,
    number: String,
    /// It belongs to whoever asks, and not to somebody else.
    pub is_own: bool,
    /// What it says about its configuration.
    pub path: String,
}

impl Server {
    /// All servers that can be reached from here.
    pub fn all() -> Vec<Self> {
        // While others open and close sockets, the kernel may leave a line out. It hardly does so twice in a row for the same one.
        let known: Vec<String> = (0..3).map(|_| fs::read_to_string("/proc/net/unix").unwrap_or_default()).collect();
        let lines = known.iter().flat_map(|known| known.lines());
        let mut names: Vec<&str> = lines.filter_map(|line| line.rsplit(' ').next()?.strip_prefix('@')).collect();
        let ending = ending();
        names.retain(|name| name.starts_with(NAME) && name.ends_with(&ending));
        // A connection to it is in the list too.
        names.sort_unstable();
        names.dedup();
        names.into_iter().filter_map(|name| Self::of(name[NAME.len()..].strip_suffix(&*ending)?)).collect()
    }

    /// The one with this process, if it runs.
    pub fn of(number: &str) -> Option<Self> {
        let mut new = Self { name: format!("{NAME}{number}{}", ending()), number: number.to_owned(), is_own: false, path: String::new() };
        let (stream, is_own) = new.reach().ok()?;
        let path = converse(stream, WHO).ok()?.unwrap_or_default();
        (new.is_own, new.path) = (is_own, path.trim().to_owned());
        Some(new)
    }

    pub fn number(&self) -> &str {
        &self.number
    }

    /// A connection to it, and whether it belongs to whoever asks.
    fn reach(&self) -> io::Result<(UnixStream, bool)> {
        let stream = UnixStream::connect_addr(&SocketAddr::from_abstract_name(&self.name)?)?;
        let who = rights::other_end(&stream)?;
        // Anybody could take such a name, but nobody the number of another process.
        if who.pid.to_string() != self.number {
            return Err(io::ErrorKind::ConnectionRefused.into());
        }
        Ok((stream, rights::is_own(who.uid)))
    }

    /// Has it do something, and waits until it is done.
    pub fn ask(&self, word: &str) -> io::Result<Result<String, String>> {
        converse(self.reach()?.0, word)
    }
}

fn converse(mut stream: UnixStream, word: &str) -> io::Result<Result<String, String>> {
    stream.write_all(format!("{word}\n").as_bytes())?;
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer)?;
    let answer = String::from_utf8_lossy(&answer);
    let (word, text) = answer.split_once('\n').ok_or(io::ErrorKind::UnexpectedEof)?;
    // It goes to a terminal, and anybody could wait behind such a name.
    let text = text.chars().filter(|&c| c == '\n' || !c.is_control()).collect();
    Ok(if word == "yes" { Ok(text) } else { Err(text) })
}
