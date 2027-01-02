//! How a server gives its place to one that it has started. They talk over a local socket, which is the input of the new one:
//!
//! | The new one                          | The old one                                               |
//! | ------------------------------------ | --------------------------------------------------------- |
//! | `udp`: it knows ports for UDP        |                                                           |
//! | `hello`: its configuration is right  |                                                           |
//! |                                      | all its sockets and secrets, and `end`                    |
//! | `ready`: its workers wait            |                                                           |
//! |                                      | `go`: whoever comes now is yours                          |
//! | `well`: it has run for a while       |                                                           |
//! |                                      | `main`: whoever watches over the server looks at you now  |
//!
//! Until the new one is well, the old one can go on at once. After that, it only finishes what it has begun, and hears `reopen` and `stop`.
use crate::{doors::Doors, guard, server::Shared};
use std::{
    collections::BTreeMap,
    env,
    ffi::{OsStr, OsString},
    fs::{self, File},
    io::{self, Read, Seek},
    mem,
    os::{
        fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::{
            ffi::OsStringExt,
            fs::{FileTypeExt, MetadataExt},
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    ptr, thread,
    time::{Duration, Instant},
};
use tls::Seed;

/// Both have to mean the same by what they say.
pub const LANGUAGE: &str = "1";
/// How long one may wait for the other while both are busy with nothing else.
const PATIENCE: Duration = Duration::from_secs(10);
/// How long to try again if too many sockets of others are under way.
const MOMENT: Duration = Duration::from_secs(1);
/// So many sockets go into one message. The kernel takes 253 at most.
pub const MANY: usize = 200;
/// Room for the notes with them, in pieces of eight bytes, and for the text.
const NOTES: usize = 140;
const TEXT: usize = 64 * 1024;

/// What a process that another one has started is there for.
const TASK: &str = "JETGATE_TASK";
const TAKE_OVER: &str = "take over";
const STAND_IN: &str = "stand in";
const GO_BEHIND: &str = "go to the background";

pub enum Task {
    /// To take the place of the one at the other end.
    TakeOver(Line),
    /// To be the server in the background. The one at the other end has been called and waits until it is ready.
    GoBehind(Line),
}

/// Whether this process has been started to take the place of another one.
pub fn takes_over() -> bool {
    env::var(TASK).is_ok_and(|task| task == TAKE_OVER)
}

/// Whether it is there to stand where the first server stood, until the last one has ended.
pub fn stands_in() -> bool {
    env::var(TASK).is_ok_and(|task| task == STAND_IN)
}

/// Whose place this process takes, if it is no usual start.
pub fn task() -> Option<Task> {
    match env::var(TASK).ok()?.as_str() {
        TAKE_OVER => Line::from_input().map(Task::TakeOver),
        GO_BEHIND => Line::from_input().map(Task::GoBehind),
        _ => None,
    }
}

/// One end of the way between two servers. What is said arrives in one piece.
pub struct Line(OwnedFd);

impl From<Line> for OwnedFd {
    fn from(line: Line) -> Self {
        line.0
    }
}

pub struct Message {
    pub text: String,
    pub sockets: Vec<OwnedFd>,
}

fn set_time(socket: &OwnedFd, name: i32) -> io::Result<()> {
    let time = libc::timeval { tv_sec: PATIENCE.as_secs() as _, tv_usec: 0 };
    // SAFETY: the value has the size that is passed.
    let result =
        unsafe { libc::setsockopt(socket.as_raw_fd(), libc::SOL_SOCKET, name, (&raw const time).cast(), size_of_val(&time) as u32) };
    if result < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

impl Line {
    fn new(socket: OwnedFd) -> io::Result<Self> {
        set_time(&socket, libc::SO_RCVTIMEO)?;
        set_time(&socket, libc::SO_SNDTIMEO)?;
        Ok(Self(socket))
    }

    fn pair() -> io::Result<(Self, Self)> {
        let (one, other) = Self::lasting()?;
        Ok((Self::new(one.0)?, Self::new(other.0)?))
    }

    /// Both ends of a line on which each side waits for as long as the other one takes.
    pub fn lasting() -> io::Result<(Self, Self)> {
        let mut both = [0; 2];
        // SAFETY: there is room for two, and they belong to nobody else.
        unsafe {
            if libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0, both.as_mut_ptr()) < 0 {
                return Err(io::Error::last_os_error());
            }
            let [one, other] = both.map(|fd| Self(OwnedFd::from_raw_fd(fd)));
            Ok((one, other))
        }
    }

    /// Takes the line out of the place of the input, where nobody else should find it.
    fn from_input() -> Option<Self> {
        let nothing = File::open("/dev/null").ok()?;
        // SAFETY: the calls take no pointers, and the copy belongs to nobody else.
        let line = unsafe {
            let copy = libc::fcntl(libc::STDIN_FILENO, libc::F_DUPFD_CLOEXEC, 3);
            if copy < 0 {
                return None;
            }
            let copy = OwnedFd::from_raw_fd(copy);
            if libc::dup2(nothing.as_raw_fd(), libc::STDIN_FILENO) < 0 {
                return None;
            }
            copy
        };
        // It fails for whatever is no socket, and then somebody has set the variable by hand.
        Self::new(line).ok()
    }

    pub fn number(&self) -> RawFd {
        self.0.as_raw_fd()
    }

    /// The end of another line, which came over this one.
    pub fn given(socket: OwnedFd) -> Self {
        Self(socket)
    }

    pub fn say(&self, text: &str) -> io::Result<()> {
        self.send(text, &[], 0)
    }

    /// Says it if the other side has room for it.
    pub fn say_now(&self, text: &str) -> io::Result<()> {
        self.send(text, &[], libc::MSG_DONTWAIT)
    }

    /// Gives the other side its own descriptors of these sockets.
    pub fn give(&self, text: &str, sockets: &[RawFd]) -> io::Result<()> {
        self.send(text, sockets, 0)
    }

    /// The same if the other side has room for it.
    pub fn give_now(&self, text: &str, sockets: &[RawFd]) -> io::Result<()> {
        self.send(text, sockets, libc::MSG_DONTWAIT)
    }

    fn send(&self, text: &str, sockets: &[RawFd], flags: i32) -> io::Result<()> {
        let mut place = libc::iovec { iov_base: text.as_ptr().cast_mut().cast(), iov_len: text.len() };
        let mut notes = [0_u64; NOTES];
        let length = size_of_val(sockets);
        assert!(length <= MANY * size_of::<RawFd>() && !text.is_empty(), "a message holds this much");
        // SAFETY: everything that the message points to lives until the call is over, and the notes have room for this many.
        let mut send = || unsafe {
            let mut message: libc::msghdr = mem::zeroed();
            (message.msg_iov, message.msg_iovlen) = (&raw mut place, 1);
            if !sockets.is_empty() {
                message.msg_control = notes.as_mut_ptr().cast();
                message.msg_controllen = libc::CMSG_SPACE(length as u32) as _;
                let note = libc::CMSG_FIRSTHDR(&raw const message);
                ((*note).cmsg_level, (*note).cmsg_type) = (libc::SOL_SOCKET, libc::SCM_RIGHTS);
                (*note).cmsg_len = libc::CMSG_LEN(length as u32) as _;
                ptr::copy_nonoverlapping(sockets.as_ptr().cast::<u8>(), libc::CMSG_DATA(note), length);
            }
            if libc::sendmsg(self.0.as_raw_fd(), &raw const message, flags | libc::MSG_NOSIGNAL) < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        };
        // The kernel counts what is under way for all programs of this user, and refuses more than this one may have open. What others send
        // has arrived in a moment.
        let is_full = |result: &io::Result<()>| result.as_ref().is_err_and(|e| e.raw_os_error() == Some(libc::ETOOMANYREFS));
        let until = Instant::now() + MOMENT;
        loop {
            let result = send();
            if !is_full(&result) || Instant::now() >= until {
                return result;
            }
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// Waits for the next message. None if the other side is gone.
    pub fn hear(&self) -> io::Result<Option<Message>> {
        self.receive(0)
    }

    /// The next message, if it is there already.
    pub fn hear_now(&self) -> io::Result<Option<Message>> {
        self.receive(libc::MSG_DONTWAIT)
    }

    fn receive(&self, flags: i32) -> io::Result<Option<Message>> {
        let mut text = vec![0; TEXT];
        let mut notes = [0_u64; NOTES];
        let mut sockets = Vec::new();
        let mut place = libc::iovec { iov_base: text.as_mut_ptr().cast(), iov_len: text.len() };
        // SAFETY: everything that the message points to lives until the last note was read. The descriptors in it belong to us.
        let (length, is_cut) = unsafe {
            let mut message: libc::msghdr = mem::zeroed();
            (message.msg_iov, message.msg_iovlen) = (&raw mut place, 1);
            message.msg_control = notes.as_mut_ptr().cast();
            message.msg_controllen = size_of_val(&notes) as _;
            let length = libc::recvmsg(self.0.as_raw_fd(), &raw mut message, flags | libc::MSG_CMSG_CLOEXEC);
            if length < 0 {
                return Err(io::Error::last_os_error());
            }
            let mut note = libc::CMSG_FIRSTHDR(&raw const message);
            while !note.is_null() {
                if ((*note).cmsg_level, (*note).cmsg_type) == (libc::SOL_SOCKET, libc::SCM_RIGHTS) {
                    let count = ((*note).cmsg_len as usize - libc::CMSG_LEN(0) as usize) / size_of::<RawFd>();
                    let first = libc::CMSG_DATA(note).cast::<RawFd>();
                    sockets.extend((0..count).map(|at| OwnedFd::from_raw_fd(first.add(at).read_unaligned())));
                }
                note = libc::CMSG_NXTHDR(&raw const message, note);
            }
            (length as usize, message.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0)
        };
        if length == 0 {
            return Ok(None);
        }
        text.truncate(length);
        match String::from_utf8(text) {
            Ok(text) if !is_cut => Ok(Some(Message { text, sockets })),
            _ => Err(io::ErrorKind::InvalidData.into()),
        }
    }
}

/// All that one server gives to the next.
pub struct Gift {
    /// The process that it comes from.
    pub from: u32,
    /// How many servers have had this place before.
    pub generation: u8,
    /// Clients of HTTP/3 are known by it.
    pub secret: [u8; 32],
    /// Visitors come back with tickets that this opens.
    pub seed: Seed,
    pub doors: Doors,
    /// The servers before, those that still have visitors.
    pub older: Vec<Older>,
    /// Where messages go.
    pub errors: OwnedFd,
    /// The original file or terminal of a background server, for a later reload without error_log.
    pub original_errors: Option<File>,
    /// Where to open the current log again if the script that started us has left.
    pub kept_log: Option<PathBuf>,
}

/// A server from before. It still has visitors, and hears what it should do.
pub struct Older {
    pub number: u32,
    pub generation: u8,
    pub line: Line,
    /// How many visitors it has said to have. Nothing until it has said so.
    pub left: Option<usize>,
    /// How many requests are still under way there: for each address that is paused, and for each address in a group.
    pub busy: BTreeMap<String, u32>,
}

impl Older {
    pub fn new(number: u32, generation: u8, line: Line) -> Self {
        Self { number, generation, line, left: None, busy: BTreeMap::new() }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn from_hex(text: &str) -> Option<[u8; 32]> {
    let mut bytes = [0; 32];
    let digits = text.as_bytes().chunks_exact(2);
    if text.len() != 2 * bytes.len() {
        return None;
    }
    for (byte, digits) in bytes.iter_mut().zip(digits) {
        *byte = u8::from_str_radix(str::from_utf8(digits).ok()?, 16).ok()?;
    }
    Some(bytes)
}

impl Gift {
    /// Gives it away. The ports for UDP services come with it if the next server knows about them.
    pub fn send(
        line: &Line,
        own: &Shared,
        doors: &mut Doors,
        older: &[Older],
        knows_udp: bool,
        original_errors: Option<&File>,
        kept_log: Option<&Path>,
    ) -> io::Result<()> {
        let seed = tls::ticket_seed().ok_or(io::ErrorKind::Unsupported)?;
        let (number, generation, time) = (guard::number(), own.generation, seed.time);
        line.say(&format!("server {number} {generation} {} {time} {}", hex(&own.secret), hex(&seed.secret)))?;
        doors.give(line, generation)?;
        if knows_udp {
            doors.give_ports(line)?;
        }
        for Older { number, generation, line: other, .. } in older {
            line.give(&format!("older {number} {generation}"), &[other.number()])?;
        }
        // Earlier versions take the last descriptor for the current messages.
        match original_errors {
            Some(original) => line.give("end", &[original.as_raw_fd(), libc::STDERR_FILENO]),
            None => {
                let end = kept_log.map_or_else(|| "end".to_owned(), |path| format!("end {}", hex(path.as_os_str().as_encoded_bytes())));
                line.give(&end, &[libc::STDERR_FILENO])
            }
        }
    }

    /// Says that this server is ready for it, and waits until all of it is here.
    pub fn receive(line: &Line) -> Result<Self, String> {
        let gone = "the server that was here before is gone";
        // A server that knows nothing about them does not listen to this word.
        line.say("udp")
            .and_then(|()| line.say("log"))
            .and_then(|()| line.say(&format!("hello {LANGUAGE} {}", env!("CARGO_PKG_VERSION"))))
            .map_err(|_| gone)?;
        let hear = || line.hear().map_err(|e| format!("the server that is here has not said what it has: {e}"))?.ok_or(gone.to_owned());
        let first = hear()?;
        let unknown =
            |text: &str| format!("the server that is here has said something unknown: {}", text.lines().next().unwrap_or_default());
        let read = |text: &str| -> Option<(u32, u8, [u8; 32], Seed)> {
            let mut parts = text.strip_prefix("server ")?.split(' ');
            let mut next = || parts.next();
            let (number, generation) = (next()?.parse().ok()?, next()?.parse::<u8>().ok()?);
            let secret = from_hex(next()?)?;
            Some((number, generation, secret, Seed { time: next()?.parse().ok()?, secret: from_hex(next()?)? }))
        };
        let (from, before, secret, seed) = read(&first.text).ok_or_else(|| unknown(&first.text))?;
        let (mut doors, mut older) = (Doors::default(), Vec::new());
        loop {
            let mut message = hear()?;
            let text = message.text.clone();
            let log = text.strip_prefix("end ");
            if text == "end" || log.is_some() {
                // The directory of a configuration need not be UTF-8.
                let kept_log = log
                    .map(|path| {
                        let (pairs, rest) = path.as_bytes().as_chunks::<2>();
                        if !rest.is_empty() {
                            return Err(unknown(&text));
                        }
                        let path =
                            pairs.iter().map(|pair| u8::from_str_radix(str::from_utf8(pair).ok()?, 16).ok()).collect::<Option<Vec<_>>>();
                        path.map(|bytes| PathBuf::from(OsString::from_vec(bytes))).ok_or_else(|| unknown(&text))
                    })
                    .transpose()?;
                let errors = message.sockets.pop().ok_or_else(|| unknown(&text))?;
                let original_errors = message.sockets.pop().map(File::from);
                return Ok(Self {
                    from,
                    generation: before.wrapping_add(1),
                    secret,
                    seed,
                    doors,
                    older,
                    errors,
                    original_errors,
                    kept_log,
                });
            }
            let known = if let Some((number, generation)) = text.strip_prefix("older ").and_then(|rest| rest.split_once(' ')) {
                let line = message.sockets.pop().map(Line::given);
                let read = |line| Some(Older::new(number.parse().ok()?, generation.parse().ok()?, line));
                line.and_then(read).map(|one| older.push(one))
            } else {
                doors.accept(message)
            };
            known.ok_or_else(|| unknown(&text))?;
        }
    }
}

/// How this server was started, so that it can be done again.
pub struct Program {
    pub path: PathBuf,
    args: Vec<OsString>,
    /// Where the paths behind it start.
    folder: PathBuf,
    /// Which file it was.
    file: Option<(u64, u64, i64)>,
}

fn which(path: &Path) -> Option<(u64, u64, i64)> {
    let about = path.metadata().ok()?;
    Some((about.dev(), about.ino(), about.mtime()))
}

impl Program {
    /// It has to come before the first change of the folder.
    pub fn of_this() -> Self {
        let args: Vec<OsString> = env::args_os().collect();
        let folder = env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
        let name = args.first().map_or(OsStr::new(""), |name| name);
        let found = if name.as_encoded_bytes().contains(&b'/') {
            Some(folder.join(name))
        } else {
            let paths = env::var_os("PATH").unwrap_or_default();
            env::split_paths(&paths).map(|path| folder.join(path).join(name)).find(|path| path.is_file())
        };
        // Whoever starts a program can give it any name. By its path, an update of a link is found too.
        let path = found.filter(|path| path.is_file()).or_else(|| env::current_exe().ok()).unwrap_or_default();
        Self { file: which(&path), path, args, folder }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether somebody has put another one in its place since then.
    pub fn is_other(&self) -> bool {
        which(&self.path).is_some_and(|now| self.file != Some(now))
    }

    /// Calls it by the same name, with the same words behind it.
    pub fn call(&self, command: &mut Command) {
        if let [name, args @ ..] = &self.args[..] {
            command.arg0(name).args(args);
        }
    }

    /// The same call once more, for a task and with a line to this process.
    fn again(&self, task: &str, line: Line) -> Command {
        let mut command = Command::new(&self.path);
        self.call(&mut command);
        command.env(TASK, task).current_dir(&self.folder).stdin(Stdio::from(line.0));
        command
    }

    /// Starts it once more, to take the place of this one.
    pub fn start(&self) -> io::Result<(Line, u32, Said)> {
        let (own, line) = Line::pair()?;
        let said = Said::new()?;
        // systemd has named this process as the one that it wants to hear from.
        let child = self.again(TAKE_OVER, line).env_remove("WATCHDOG_PID").stderr(Stdio::from(said.0.try_clone()?)).spawn()?;
        Ok((own, child.id(), said))
    }

    /// Starts it once more in the background, where no terminal can end it, and waits. Whether it is ready: if not, it has said why.
    pub fn go_behind(&self) -> io::Result<bool> {
        let (own, line) = Line::pair()?;
        let mut command = self.again(GO_BEHIND, line);
        // SAFETY: the call takes no memory and no lock, so it may stand between the two processes.
        unsafe { command.pre_exec(|| if libc::setsid() < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }) };
        let mut server = command.stdout(Stdio::null()).spawn()?;
        // It holds the other end of the line, which has to close with the server.
        drop(command);
        loop {
            match own.hear() {
                Ok(Some(_)) => return Ok(true),
                Ok(None) => return server.wait().map(|_| false),
                // A start may take longer than an answer does.
                Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => {}
                Err(e) => return Err(e),
            }
        }
    }
}

/// What a new server writes until it has taken over. A file in memory, so that it never waits for whoever reads it.
pub struct Said(File);

impl From<Said> for OwnedFd {
    fn from(said: Said) -> Self {
        said.0.into()
    }
}

impl Said {
    /// One that another process has made.
    pub fn given(file: OwnedFd) -> Self {
        Self(file.into())
    }

    fn new() -> io::Result<Self> {
        // SAFETY: the name ends with a zero, and the descriptor belongs to nobody else.
        match unsafe { libc::memfd_create(c"jetgate".as_ptr(), libc::MFD_CLOEXEC) } {
            // SAFETY: it was just opened, and nobody else has it.
            descriptor @ 0.. => Ok(Self(unsafe { File::from_raw_fd(descriptor) })),
            _ => Err(io::Error::last_os_error()),
        }
    }

    pub fn read(mut self) -> String {
        let mut text = Vec::new();
        let _ = self.0.rewind().and_then(|()| self.0.by_ref().take(TEXT as u64).read_to_end(&mut text));
        String::from_utf8_lossy(&text).into_owned()
    }
}

/// Keep a file or terminal for later. Keeping a pipe open would make a script wait until the server stops.
pub fn original_errors() -> Option<File> {
    let file = File::from(io::stderr().as_fd().try_clone_to_owned().ok()?);
    let kind = file.metadata().ok()?.file_type();
    (kind.is_file() || kind.is_char_device()).then_some(file)
}

/// From now on, this process writes its messages where the server before it did.
pub fn write_errors_to(place: &impl AsRawFd) {
    write_errors_here(place);
    guard::write_errors_to(place.as_raw_fd());
}

/// The same for this process alone.
pub fn write_errors_here(place: &impl AsRawFd) {
    // SAFETY: the call takes no pointer.
    unsafe { libc::dup2(place.as_raw_fd(), libc::STDERR_FILENO) };
}

/// Whether the messages of this process go into this file.
pub fn writes_errors_to(path: &Path) -> bool {
    let place = |path: &Path| path.metadata().ok().map(|about| (about.dev(), about.ino()));
    place(Path::new("/proc/self/fd/2")).is_some_and(|now| place(path) == Some(now))
}

/// Becomes a process that needs hardly any memory, and stays until the servers after it have ended. Whoever has started this one, be it a
/// container or a shell, would otherwise believe that all is over.
pub fn become_stand_in() -> io::Error {
    Command::new("/proc/self/exe").arg0("jetgate").arg("stands in for the server that it has started").env(TASK, STAND_IN).exec()
}

/// The processes that this one has started, or that were left to it.
pub fn children() -> Vec<i32> {
    let own = std::process::id().to_string();
    let parent = |number: i32| {
        let about = fs::read_to_string(format!("/proc/{number}/stat")).ok()?;
        // The name before it can hold everything, also brackets.
        Some(about.rsplit_once(") ")?.1.split(' ').nth(1)?.to_owned())
    };
    let all = fs::read_dir("/proc").into_iter().flatten().flatten();
    all.filter_map(|entry| entry.file_name().to_str()?.parse().ok()).filter(|&number| parent(number).is_some_and(|of| of == own)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;

    #[test]
    fn sockets_go_from_one_to_the_other() {
        let (one, other) = Line::pair().unwrap();
        let (mut near, far) = UnixStream::pair().unwrap();
        let all: Vec<RawFd> = vec![far.as_raw_fd(); MANY];
        one.give("here they are", &all).unwrap();
        one.say("and now?").unwrap();
        drop((one, far));
        let message = other.hear().unwrap().unwrap();
        assert_eq!((&*message.text, message.sockets.len()), ("here they are", MANY));
        assert_eq!(other.hear().unwrap().unwrap().text, "and now?");
        assert!(other.hear().unwrap().is_none(), "it is gone");
        // Only when the last of them is closed does the other end hear that.
        near.set_nonblocking(true).unwrap();
        assert_eq!(near.read(&mut [0]).unwrap_err().kind(), io::ErrorKind::WouldBlock);
        drop(message);
        // Another test may be starting a program just now, which has a copy of every socket until it runs.
        near.set_nonblocking(false).unwrap();
        near.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        assert_eq!(near.read(&mut [0]).unwrap(), 0);
    }

    #[test]
    fn whoever_has_nothing_to_say_holds_nobody_up() {
        let (one, other) = Line::pair().unwrap();
        assert_eq!(other.hear_now().err().unwrap().kind(), io::ErrorKind::WouldBlock);
        while one.say_now("left 3").is_ok() {}
        assert_eq!(other.hear_now().unwrap().unwrap().text, "left 3");
    }
}
