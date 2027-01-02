//! The way from a command to the server that runs. It is a local socket with a name and no file, so nothing is left behind, and it works
//! where nothing can be written.
use crate::{certificates, net, rights, spool};
use std::{
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    os::{
        fd::{AsRawFd, RawFd},
        linux::net::SocketAddrExt,
        unix::{
            fs::MetadataExt,
            net::{SocketAddr, UnixListener, UnixStream},
        },
    },
    process, thread,
    time::{Duration, Instant},
};

/// The name is this, the number of the process, and where that number counts.
const NAME: &str = "jetgate/";
/// How long the other side may take for a line.
const PATIENCE: Duration = Duration::from_secs(5);

/// How long a server may take to say which one it is. It may have to read a large configuration first.
pub const LONG_ENOUGH: Duration = Duration::from_secs(10);

/// How long a server with a full waiting line holds up a command that has found another one.
const MOMENT: Duration = Duration::from_secs(1);

/// So many who may not give commands are sent away at a time.
const STRANGERS: usize = 16;

/// The longest line, which may name a page.
const LONGEST: u64 = 100_000;

/// How long a server of another user may take to do something, and how much it may say about that. Anything can be behind its name.
const STRANGER: (Duration, u64) = (Duration::from_secs(60), 64 << 20);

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
        let open = |more: &str| {
            let name = format!("{NAME}{}{more}{}", process::id(), ending());
            UnixListener::bind_addr(&SocketAddr::from_abstract_name(name)?)
        };
        // Anybody can take the name of a process that is still to come. Nobody guesses this one, and commands find it in the list of the system.
        let listener = open("").or_else(|e| match e.kind() {
            io::ErrorKind::AddrInUse => open(&format!(".{:032x}", u128::from_ne_bytes(spool::random()?))),
            _ => Err(e),
        })?;
        listener.set_nonblocking(true)?;
        Ok(Self(listener))
    }

    pub fn number(&self) -> RawFd {
        self.0.as_raw_fd()
    }

    /// The next one who may give commands. Anybody can knock here without a pause, so after some of those the caller looks at everything else
    /// first.
    pub fn visitor(&self) -> Option<UnixStream> {
        for _ in 0..STRANGERS {
            let (stream, _) = self.0.accept().ok()?;
            if rights::other_end(&stream).is_ok_and(|who| who.uid == 0 || rights::is_own(who.uid)) {
                return Some(stream);
            }
            // Nobody waits for somebody who does not listen.
            let _ = stream.set_nonblocking(true);
            let _ = (&stream).write_all(b"no\nThis server belongs to somebody else. Say it as that user, or with sudo.\n");
        }
        None
    }

    /// The next command, if one is there.
    pub fn next(&self) -> Option<Call> {
        loop {
            if let Ok(call) = Call::of(self.visitor()?) {
                return Some(call);
            }
        }
    }
}

impl Call {
    /// Waits a moment for what somebody wants.
    pub fn of(stream: UnixStream) -> io::Result<Self> {
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(PATIENCE))?;
        stream.set_write_timeout(Some(PATIENCE))?;
        let mut word = String::new();
        BufReader::new(&stream).take(LONGEST).read_line(&mut word)?;
        Ok(Self { word: word.trim().to_owned(), stream })
    }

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
    /// The user that it runs as.
    owner: u32,
    /// Where it has its configuration from, or why nobody knows.
    pub path: Result<String, &'static str>,
}

impl Server {
    /// All servers that can be reached from here and that whoever asks can rely on. Anybody can listen behind such a name, so those of
    /// other users are not among them.
    pub fn all() -> Vec<Self> {
        Self::with(Self::listed(), is_ours, is_keeper, LONG_ENOUGH)
    }

    /// The servers of other users.
    pub fn of_others() -> Vec<Self> {
        Self::with(Self::listed(), |owner| !is_ours(owner), |_| false, LONG_ENOUGH)
    }

    /// The one with this process, if it runs.
    pub fn of(number: &str) -> Option<Self> {
        let mut named = Self::listed();
        named.retain(|server| server.number == number);
        // Should the kernel have left it out of its list, this is its name.
        let usual = format!("{NAME}{number}{}", ending());
        if named.iter().all(|server| server.name != usual) {
            named.push(Self::new(usual, number));
        }
        Self::with(named, is_ours, |_| true, LONG_ENOUGH).pop()
    }

    fn new(name: String, number: &str) -> Self {
        Self { name, number: number.to_owned(), owner: u32::MAX, path: Err(SILENT) }
    }

    /// Whatever has a name like a server.
    fn listed() -> Vec<Self> {
        // While others open and close sockets, the kernel may leave a line out. It hardly does so twice in a row for the same one.
        let known: Vec<Vec<u8>> = (0..3).map(|_| fs::read("/proc/net/unix").unwrap_or_default()).collect();
        // Everybody chooses names there, also some that are no text.
        let known: Vec<_> = known.iter().map(|known| String::from_utf8_lossy(known)).collect();
        let lines = known.iter().flat_map(|known| known.lines());
        let mut names: Vec<&str> = lines.filter_map(|line| line.rsplit(' ').next()?.strip_prefix('@')).collect();
        names.retain(|name| name.starts_with(NAME));
        // A connection to it is in the list too.
        names.sort_unstable();
        names.dedup();
        let ending = ending();
        let server = |name: &str| {
            let number = name.strip_prefix(NAME)?.strip_suffix(&*ending)?.split('.').next()?;
            Some(Self::new(name.to_owned(), number))
        };
        names.into_iter().filter_map(server).collect()
    }

    /// Those of these that run and belong to such a user, or if there is none, to one of the second kind. Each comes with its configuration.
    /// All of them are asked before the first answer is waited for: one that is busy holds up nobody else, and one that hangs does so only
    /// for this long.
    fn with(mut named: Vec<Self>, is_wanted: impl Fn(u32) -> bool, or: impl Fn(u32) -> bool, time: Duration) -> Vec<Self> {
        let (begin, mut asked, mut others) = (Instant::now(), Vec::new(), Vec::new());
        loop {
            let mut full = Vec::new();
            for mut server in named {
                match server.reach() {
                    Ok((stream, owner)) => {
                        server.owner = owner;
                        if is_wanted(owner) {
                            asked.push((server, stream));
                        } else if or(owner) {
                            // Its connection ends here. There may be thousands, and a process can hold only so many.
                            others.push(server);
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => full.push(server),
                    Err(_) => {}
                }
            }
            if full.is_empty() || begin.elapsed() >= if asked.is_empty() { time } else { time.min(MOMENT) } {
                break;
            }
            named = full;
            thread::sleep(Duration::from_millis(10));
        }
        if asked.is_empty() {
            asked = others.into_iter().filter_map(|server| server.reach().ok().map(|(stream, _)| (server, stream))).collect();
        }
        asked.retain(|(_, stream)| say(stream, WHO).is_ok());
        let until = Instant::now() + time;
        let hear = |(server, stream)| {
            let path = match hear(stream, Some((until, LONGEST))) {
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

    pub fn owner(&self) -> u32 {
        self.owner
    }

    /// Whether whoever asks can rely on what it says.
    pub fn is_reliable(&self) -> bool {
        is_ours(self.owner) || is_keeper(self.owner)
    }

    /// A connection to it, and the user that it belongs to.
    fn reach(&self) -> io::Result<(UnixStream, u32)> {
        let stream = net::connect_by_name(&self.name)?;
        let who = rights::other_end(&stream)?;
        // Anybody could take such a name, but nobody the number of another process.
        if who.pid.to_string() != self.number {
            return Err(io::ErrorKind::ConnectionRefused.into());
        }
        Ok((stream, who.uid))
    }

    /// Has it do something, and waits until it is done. Only one that can be relied on has as much time as it needs.
    pub fn ask(&self, word: &str) -> io::Result<Result<String, String>> {
        self.ask_within(word, (!self.is_reliable()).then_some(STRANGER))
    }

    fn ask_within(&self, word: &str, limits: Option<(Duration, u64)>) -> io::Result<Result<String, String>> {
        let until = Instant::now() + LONG_ENOUGH;
        let (stream, owner) = loop {
            match self.reach() {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < until => thread::sleep(Duration::from_millis(10)),
                reached => break reached?,
            }
        };
        // It may have ended, and somebody else may have got its number since.
        if owner != self.owner {
            return Err(io::ErrorKind::ConnectionRefused.into());
        }
        say(&stream, word)?;
        hear(stream, limits.map(|(time, most)| (Instant::now() + time, most))).map_err(|e| match (limits, e.kind()) {
            (Some((time, _)), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) => {
                let (owner, time) = (self.owner, time.as_secs());
                io::Error::other(format!("It belongs to the user with the number {owner}, and has not finished within {time} seconds"))
            }
            _ => e,
        })
    }
}

/// Whether a server of this user is as good as one of whoever asks.
fn is_ours(owner: u32) -> bool {
    owner == 0 || rights::is_own(owner)
}

/// For root, whether this is the user that systemd starts the server as. Only root can have given that one the folder for its state.
fn is_keeper(owner: u32) -> bool {
    rights::is_own(0) && fs::metadata(certificates::state()).is_ok_and(|folder| folder.uid() == owner)
}

fn say(mut stream: &UnixStream, word: &str) -> io::Result<()> {
    stream.write_all(format!("{word}\n").as_bytes())
}

/// What it answers until it closes the connection. The limits are a moment, after which only what is there already counts, and a length.
fn hear(mut stream: UnixStream, limits: Option<(Instant, u64)>) -> io::Result<Result<String, String>> {
    let (mut answer, mut part) = (Vec::new(), [0; 4096]);
    loop {
        if let Some((until, most)) = limits {
            let left = until.saturating_duration_since(Instant::now());
            stream.set_read_timeout(Some(left.max(Duration::from_millis(1))))?;
            if answer.len() as u64 > most {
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
    use std::sync::Mutex;

    /// The names in these tests carry the number of this process, so they come one after the other.
    static NAMES: Mutex<()> = Mutex::new(());

    /// Those that say they are this process.
    fn here(is_of_others: bool, milliseconds: u64) -> Vec<Result<String, &'static str>> {
        known(|owner| is_ours(owner) != is_of_others, |_| false, milliseconds).into_iter().map(|server| server.path).collect()
    }

    fn known(is_wanted: impl Fn(u32) -> bool, or: impl Fn(u32) -> bool, milliseconds: u64) -> Vec<Server> {
        let number = process::id().to_string();
        let named = Server::listed().into_iter().filter(|server| server.number == number).collect();
        Server::with(named, is_wanted, or, Duration::from_millis(milliseconds))
    }

    /// A program starting in another test can still hold the listener until it has started.
    fn gone() {
        let (number, start) = (process::id().to_string(), Instant::now());
        while Server::listed().iter().any(|server| server.number == number) {
            assert!(start.elapsed() < PATIENCE, "a listener for process {number} is still open");
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(here(false, 50), []);
    }

    /// Does this while the server answers.
    fn answered<T: Send>(control: &Control, work: impl FnOnce() -> T + Send) -> T {
        thread::scope(|scope| {
            let asked = scope.spawn(work);
            while !asked.is_finished() {
                control.next().into_iter().for_each(|call| call.answer(&Ok("/etc/jetgate/jetgate.conf\n".to_owned())));
                thread::sleep(Duration::from_millis(1));
            }
            asked.join().unwrap()
        })
    }

    /// Another user of this machine who listens behind a name and never answers, and the connections that fill the waiting line.
    fn stranger(name: &[u8], is_full: bool) -> (UnixListener, Vec<UnixStream>) {
        let listen = || {
            // SAFETY: the call takes numbers only. Unlike the function of the library it changes the user of this thread alone, which ends.
            assert_eq!(unsafe { libc::syscall(libc::SYS_setresuid, 65534, 65534, 65534) }, 0);
            let listener = UnixListener::bind_addr(&SocketAddr::from_abstract_name(name).unwrap()).unwrap();
            if is_full {
                // SAFETY: the socket is open.
                assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 0) }, 0);
            }
            listener
        };
        let listener = thread::scope(|scope| scope.spawn(listen).join().unwrap());
        let mut waiting = Vec::new();
        if is_full {
            let mut knock = || net::connect_by_name(str::from_utf8(name).unwrap()).map(|stream| waiting.push(stream));
            // A command of another test can have taken a place. What counts is that there is none left.
            let why = std::iter::repeat_with(&mut knock).find_map(Result::err).unwrap();
            assert_eq!(why.kind(), io::ErrorKind::WouldBlock);
        }
        (listener, waiting)
    }

    #[test]
    fn a_server_that_hangs_is_waited_for_only_for_a_while() {
        let _alone = NAMES.lock().unwrap();
        let control = Control::open().unwrap();
        assert_eq!(here(false, 50), [Err(SILENT)]);
        assert_eq!(answered(&control, || here(false, 60_000)), [Ok("/etc/jetgate/jetgate.conf".to_owned())]);
        drop(control);
        gone();
    }

    #[test]
    fn nobody_else_gets_between_a_command_and_its_server() {
        // SAFETY: the call takes nothing.
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("skipped: only root can listen as another user");
            return;
        }
        let _alone = NAMES.lock().unwrap();
        let (number, ending) = (process::id().to_string(), ending());
        let name = |more: &str| format!("{NAME}{number}{more}{ending}").into_bytes();
        let fine = || Ok("/etc/jetgate/jetgate.conf".to_owned());
        // The name of this process is taken before it begins, others look like it, and one is no text.
        let all = [stranger(&name(""), true), stranger(&name(".silent"), false), stranger(b"\xff\xfe", false)];
        let control = Control::open().unwrap();
        let begin = Instant::now();
        assert_eq!(answered(&control, || here(false, 60_000)), [fine()]);
        assert_eq!(answered(&control, || Server::of(&number).map(|server| server.path)), Some(fine()));
        let server = answered(&control, || Server::of(&number)).unwrap();
        assert!(answered(&control, || server.ask("reload")).unwrap().is_ok());
        assert!(begin.elapsed() < LONG_ENOUGH, "{:?}", begin.elapsed());
        // A server of another user is asked only if somebody asks for it, or if root has given that user the state folder.
        assert_eq!(here(true, 50), [Err(SILENT)]);
        drop(control);
        assert_eq!(here(false, 50), []);
        let kept = known(is_ours, |owner| owner == 65534, 50);
        assert_eq!(kept.iter().map(|server| (server.owner(), server.is_reliable())).collect::<Vec<_>>(), [(65534, false)]);
        // It hears a word and says nothing, so the command ends.
        let limits = Some((Duration::from_millis(50), LONGEST));
        let why = kept[0].ask_within("status", limits).unwrap_err().to_string();
        assert_eq!(why, "It belongs to the user with the number 65534, and has not finished within 0 seconds");
        drop(all);
        gone();
    }
}
