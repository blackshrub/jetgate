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
    time::{Duration, Instant},
};

/// The name is this, the number of the process, and where that number counts.
const NAME: &str = "jetgate/";
/// How long the other side may take for a line.
const PATIENCE: Duration = Duration::from_secs(5);

/// How long a server may take to say which one it is. It may have to read a large configuration first.
pub const LONG_ENOUGH: Duration = Duration::from_secs(10);

/// The longest line, which may name a page.
const LONGEST: u64 = 100_000;

/// What a command says to find out which server this is.
pub const WHO: &str = "who";

/// What is known about a server that has said nothing in all this time.
pub const SILENT: &str = "It does not answer.";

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
    /// The user who asks. Behind `sudo` it is the one who has logged in.
    pub fn who(&self) -> String {
        let mut peer = libc::ucred { pid: 0, uid: u32::MAX, gid: u32::MAX };
        let mut size = size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: the system writes at most `size` bytes into `peer`, which has room for them. Both live until it returns.
        unsafe {
            let (peer, socket) = ((&raw mut peer).cast(), std::os::fd::AsRawFd::as_raw_fd(&self.stream));
            libc::getsockopt(socket, libc::SOL_SOCKET, libc::SO_PEERCRED, peer, &mut size)
        };
        let login = fs::read_to_string(format!("/proc/{}/loginuid", peer.pid)).ok().and_then(|text| text.trim().parse().ok());
        let user = login.filter(|&user| user != u32::MAX).unwrap_or(peer.uid);
        let users = fs::read_to_string("/etc/passwd").unwrap_or_default();
        let name = users.lines().find_map(|line| {
            let mut parts = line.split(':');
            parts.next().filter(|_| parts.nth(1).and_then(|number| number.parse().ok()) == Some(user))
        });
        name.map_or_else(|| format!("user {user}"), str::to_owned)
    }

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
    /// Where it has its configuration from, or why nobody knows.
    pub path: Result<String, &'static str>,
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
        Self::with(names.into_iter().filter_map(|name| name[NAME.len()..].strip_suffix(&*ending)), LONG_ENOUGH)
    }

    /// The one with this process, if it runs.
    pub fn of(number: &str) -> Option<Self> {
        Self::with([number].into_iter(), LONG_ENOUGH).pop()
    }

    /// Those with these processes, if they run. All of them are asked before the first answer is waited for: one that is busy holds up
    /// nobody else, and one that hangs does so only for this long.
    fn with<'a>(numbers: impl Iterator<Item = &'a str>, time: Duration) -> Vec<Self> {
        let ask = |number: &str| {
            let new = Self { name: format!("{NAME}{number}{}", ending()), number: number.to_owned(), path: Err(SILENT) };
            let stream = new.reach().ok()?;
            say(&stream, WHO).ok()?;
            Some((new, stream))
        };
        let asked: Vec<_> = numbers.filter_map(ask).collect();
        let until = Instant::now() + time;
        let hear = |(server, stream)| {
            let path = match hear(stream, Some(until)) {
                Ok(answer) => answer.ok().filter(|path| !path.trim().is_empty()).ok_or("It belongs to somebody else."),
                Err(e) if matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) => Err(SILENT),
                // It has ended meanwhile.
                Err(_) => return None,
            };
            Some(Self { path: path.map(|path| path.trim().to_owned()), ..server })
        };
        asked.into_iter().filter_map(hear).collect()
    }

    pub fn number(&self) -> &str {
        &self.number
    }

    /// A connection to it.
    fn reach(&self) -> io::Result<UnixStream> {
        let stream = UnixStream::connect_addr(&SocketAddr::from_abstract_name(&self.name)?)?;
        // Anybody could take such a name, but nobody the number of another process.
        if rights::other_end(&stream)?.pid.to_string() != self.number {
            return Err(io::ErrorKind::ConnectionRefused.into());
        }
        Ok(stream)
    }

    /// Has it do something, and waits until it is done.
    pub fn ask(&self, word: &str) -> io::Result<Result<String, String>> {
        let stream = self.reach()?;
        say(&stream, word)?;
        hear(stream, None)
    }
}

fn say(mut stream: &UnixStream, word: &str) -> io::Result<()> {
    stream.write_all(format!("{word}\n").as_bytes())
}

/// What it answers until it closes the connection. With such a time, this is a short answer, and later only what is there already counts.
fn hear(mut stream: UnixStream, until: Option<Instant>) -> io::Result<Result<String, String>> {
    let (mut answer, mut part) = (Vec::new(), [0; 4096]);
    loop {
        if let Some(until) = until {
            let left = until.saturating_duration_since(Instant::now());
            stream.set_read_timeout(Some(left.max(Duration::from_millis(1))))?;
            if answer.len() as u64 > LONGEST {
                return Err(io::ErrorKind::TimedOut.into());
            }
        }
        match stream.read(&mut part) {
            Ok(0) => break,
            Ok(length) => answer.extend_from_slice(&part[..length]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    let answer = String::from_utf8_lossy(&answer);
    let (word, text) = answer.split_once('\n').ok_or(io::ErrorKind::UnexpectedEof)?;
    // It goes to a terminal, and anybody could wait behind such a name.
    let text = text.chars().filter(|&c| c == '\n' || !c.is_control()).collect();
    Ok(if word == "yes" { Ok(text) } else { Err(text) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn a_server_that_hangs_is_waited_for_only_for_a_while() {
        let (control, number) = (Control::open().unwrap(), process::id().to_string());
        let ask = |milliseconds| Server::with([&*number].into_iter(), Duration::from_millis(milliseconds)).pop().map(|server| server.path);
        assert_eq!(ask(50), Some(Err(SILENT)));
        let path = thread::scope(|scope| {
            let asked = scope.spawn(|| ask(60_000));
            while !asked.is_finished() {
                control.next().into_iter().for_each(|call| call.answer(&Ok("/etc/jetgate/jetgate.conf\n".to_owned())));
                thread::sleep(Duration::from_millis(1));
            }
            asked.join().unwrap()
        });
        assert_eq!(path, Some(Ok("/etc/jetgate/jetgate.conf".to_owned())));
        drop(control);
        assert_eq!(ask(50), None);
    }
}
