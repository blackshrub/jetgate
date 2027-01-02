//! The process that whoever starts the server as root knows. It starts the server as a process of its own, keeps what only root may do, and
//! hands on what the system wants of them: signals, commands, and words for systemd. No visitor is ever heard here, and nothing that one has
//! sent comes into its memory.
//!
//! The server asks for what it needs over a line of its own, and each question has one answer. What happens comes to it over a second one.
use crate::{
    control::Control,
    fail, guide,
    handover::{self, Line, Program, Said},
    keeper::{self, Heard, Signals},
    net, rights, rules, systemd,
};
use std::{
    collections::VecDeque,
    env,
    fs::File,
    io::{self, Read, Write},
    mem,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::{net::UnixStream, process::CommandExt},
    },
    path::Path,
    process::{self, Command},
    sync::{Mutex, OnceLock, PoisonError},
    thread,
    time::Duration,
};

/// Where the server finds both lines: their descriptors, and the name that the system shows for the program.
const PLACE: &str = "JETGATE_GUARD";

/// So many signals are heard before it is the turn of something else.
const MANY_SIGNALS: usize = 64;

/// What a server has of the process before it.
struct Link {
    questions: Mutex<Line>,
    news: Line,
    number: u32,
}

static LINK: OnceLock<Link> = OnceLock::new();

/// What has happened.
pub enum News {
    Signal(Heard),
    Call(UnixStream),
}

/// Whether this process is there to start the server and not to be it.
pub fn is_wanted() -> bool {
    rights::is_own(0) && env::var_os(PLACE).is_none()
}

/// Takes what the guard has given to this process, if there is one. To be called before there are other threads.
pub fn meet() {
    let Ok(place) = env::var(PLACE) else { return };
    // SAFETY: nobody else looks at the variables while there is only this thread.
    unsafe { env::remove_var(PLACE) };
    let mut parts = place.splitn(3, ' ');
    let mut line = || -> Option<Line> {
        let number: RawFd = parts.next()?.parse().ok().filter(|&number| number > libc::STDERR_FILENO)?;
        // SAFETY: the calls take a number. Whoever has started this process has given it the descriptor, and nobody else knows it.
        unsafe { (libc::fcntl(number, libc::F_SETFD, libc::FD_CLOEXEC) >= 0).then(|| Line::given(OwnedFd::from_raw_fd(number))) }
    };
    let (Some(questions), Some(news)) = (line(), line()) else {
        fail(format_args!("{PLACE} is set, and only jetgate sets it itself. Start the server without it"));
    };
    let name = std::ffi::CString::new(parts.next().filter(|name| !name.is_empty()).unwrap_or("jetgate")).unwrap_or_default();
    // SAFETY: the calls take numbers, and a name that ends with a zero.
    let number = unsafe {
        libc::prctl(libc::PR_SET_NAME, name.as_ptr());
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
        libc::getppid() as u32
    };
    let _ = LINK.set(Link { questions: Mutex::new(questions), news, number });
    // It may have ended before this one has asked to hear of it, and then nobody is there any more.
    if ask("hello").is_err() {
        process::exit(1);
    }
}

pub fn is_there() -> bool {
    LINK.get().is_some()
}

/// The number that everybody knows this server by.
pub fn number() -> u32 {
    LINK.get().map_or_else(process::id, |link| link.number)
}

/// Asks for something that only root may do, and waits for it.
fn ask(question: &str) -> Result<handover::Message, String> {
    ask_with(question, &[])
}

fn ask_with(question: &str, given: &[RawFd]) -> Result<handover::Message, String> {
    let gone = || "the process with the rights of root does not answer".to_owned();
    let line = LINK.get().ok_or_else(gone)?.questions.lock().unwrap_or_else(PoisonError::into_inner);
    line.give(question, given).map_err(|_| gone())?;
    let answer = loop {
        match line.hear() {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            other => break other.ok().flatten().ok_or_else(gone)?,
        }
    };
    match answer.text.split_once('\n') {
        Some(("yes", text)) => Ok(handover::Message { text: text.to_owned(), sockets: answer.sockets }),
        Some((_, why)) => Err(why.to_owned()),
        None => Err(gone()),
    }
}

/// Tells systemd something. Only the process that it knows may do so.
pub fn say(state: &str) {
    let _ = ask(&format!("systemd {state}"));
}

/// The server hears signals from now on.
pub fn is_up() {
    let _ = ask("up");
}

/// Has the next server hear a signal too.
pub fn pass_on(signal: i32) {
    let _ = ask(&format!("pass {signal}"));
}

/// Starts the program once more, to take the place of this server. As [`Program::start`].
pub fn start_next() -> Result<(Line, u32, Said), String> {
    let mut answer = ask("next")?;
    let unknown = "its descriptors have not arrived";
    let said = answer.sockets.pop().ok_or(unknown)?;
    let line = answer.sockets.pop().ok_or(unknown)?;
    Ok((Line::given(line), answer.text.parse().map_err(|_| unknown)?, Said::given(said)))
}

/// Ends that one, if it is not at its end already, and says how it has ended. One that is `leaving` has closed its line by itself, and how it
/// ends is known in a moment.
pub fn end_next(is_leaving: bool) -> Option<i32> {
    ask(if is_leaving { "end soon" } else { "end now" }).ok()?.text.parse().ok()
}

/// The next server has this number now. Of those that were next before it, nobody asks any more how they have ended.
pub fn follow(number: u32) {
    let _ = ask(&format!("follow {number}"));
}

/// Has the guard write its messages where this process writes its own. It would hold open what this one has left.
pub fn write_errors_to(place: RawFd) {
    let _ = ask_with("errors", &[place]);
}

/// Has commands find this server, or no longer.
pub fn open_control() -> Result<(), String> {
    ask("control").map(drop)
}

pub fn close_control() {
    let _ = ask("silence");
}

/// What has happened since the last time, and where to wait for more.
pub fn news() -> Option<News> {
    let mut message = LINK.get()?.news.hear_now().ok().flatten()?;
    if message.text == "call" {
        return Some(News::Call(message.sockets.pop()?.into()));
    }
    let mut numbers = message.text.strip_prefix("signal ")?.split(' ').map(|number| number.parse::<u32>().ok());
    let mut next = || numbers.next().flatten();
    let heard = Heard { signal: next()? as i32, sender: next()?, is_passed_on: next()? == 1, is_for_all: next()? == 1 };
    // If this server ended before it got here, the signal would be for the next one.
    let _ = ask("heard");
    Some(News::Signal(heard))
}

pub fn news_line() -> Option<RawFd> {
    LINK.get().map(|link| link.news.number())
}

struct Guard {
    program: Program,
    signals: Signals,
    /// The server, and both lines to it.
    server: i32,
    questions: Line,
    news: Line,
    /// What it has no room for yet, with the connection that belongs to it. It may ask something before it listens again, so nobody waits
    /// for that here.
    unsaid: VecDeque<(String, Option<UnixStream>)>,
    /// The signals that it has not taken yet. If it ends before that, they are for the next server.
    unheard: VecDeque<Heard>,
    /// It has closed its end, so nothing comes any more.
    is_silent: bool,
    /// Until it hears signals, they end it, as they end every program that says nothing about them.
    is_up: bool,
    control: Option<Control>,
    /// The next server.
    next: Option<i32>,
    /// All that were next and may still run. Any other child is none of ours: whoever has started this process may have left it some, and the
    /// first process of a container gets those that nobody else has.
    heirs: Vec<i32>,
    /// It may end when it likes, because somebody stands where the first server stood, or systemd knows the next one.
    is_followed: bool,
}

/// Starts the server and looks after it until it has ended.
pub fn run() -> ! {
    let program = Program::of_this();
    let signals = Signals::catch().unwrap_or_else(|e| fail(format_args!("the system does not hand over signals: {e}")));
    rights::give_up_all_but(&[rights::RESOURCE]);
    rights::close_new_files();
    // Only who may have many files open may hand over some while other programs do so too.
    net::allow_files();
    guide::attempt::end_together();
    let is_followed = handover::takes_over() || (systemd::is_there() && process::id() != 1);
    let (server, questions, news) = start(&program).unwrap_or_else(|e| fail(format_args!("the server cannot be started: {e}")));
    // What stands there belongs to the server now, such as the line to the one before it, which has to close with it.
    if let Ok(nothing) = File::open("/dev/null") {
        // SAFETY: the call takes no pointer.
        unsafe { libc::dup2(nothing.as_raw_fd(), libc::STDIN_FILENO) };
    }
    let (unsaid, unheard) = (VecDeque::new(), VecDeque::new());
    let (is_silent, is_up, control, next, heirs) = (false, false, None, None, Vec::new());
    let mut guard =
        Guard { program, signals, server, questions, news, unsaid, unheard, is_silent, is_up, control, next, heirs, is_followed };
    loop {
        guard.wait();
        guard.look();
    }
}

/// Starts the same program as a server, with one end of both lines.
fn start(program: &Program) -> io::Result<(i32, Line, Line)> {
    let ((questions, asks), (news, hears)) = (Line::lasting()?, Line::lasting()?);
    let given = [asks.number(), hears.number()];
    let name = std::fs::read_to_string("/proc/self/comm").unwrap_or_default();
    // It is the same file also if somebody has put another one in its place by now. Without /proc, only the path is known.
    let own = Path::new("/proc/self/exe");
    let mut command = Command::new(if own.exists() { own } else { program.path() });
    program.call(&mut command);
    command.env(PLACE, format!("{} {} {}", given[0], given[1], name.trim_end()));
    let keep = move || {
        // SAFETY: the calls take numbers, and an empty set, which is made of zeros. This process only blocks signals for itself.
        let is_kept = unsafe {
            libc::pthread_sigmask(libc::SIG_SETMASK, &std::mem::zeroed(), std::ptr::null_mut());
            given.iter().all(|&line| libc::fcntl(line, libc::F_SETFD, 0) >= 0)
        };
        if is_kept { Ok(()) } else { Err(io::Error::last_os_error()) }
    };
    // SAFETY: between the two processes, it only calls the kernel.
    unsafe { command.pre_exec(keep) };
    Ok((command.spawn()?.id() as i32, questions, news))
}

impl Guard {
    /// Sleeps until somebody wants something.
    fn wait(&self) {
        let ask = |fd, events| libc::pollfd { fd, events, revents: 0 };
        let mut asked = vec![ask(self.signals.number(), libc::POLLIN)];
        if !self.is_silent {
            asked.push(ask(self.questions.number(), libc::POLLIN));
        }
        // Whoever wants something waits at the door until the server has heard the others.
        if !self.unsaid.is_empty() {
            asked.push(ask(self.news.number(), libc::POLLOUT));
        } else if let Some(control) = &self.control {
            asked.push(ask(control.number(), libc::POLLIN));
        }
        // SAFETY: the list is as long as it is said to be.
        unsafe { libc::poll(asked.as_mut_ptr(), asked.len() as u64, -1) };
    }

    fn look(&mut self) {
        while !self.is_silent {
            match self.questions.hear_now() {
                Ok(Some(message)) => self.answer(&message),
                Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => break,
                _ => self.is_silent = true,
            }
        }
        // A program can end one process after the other without a pause. Whoever asks gets an answer all the same.
        let mut has_ended = false;
        for heard in (0..MANY_SIGNALS).map_while(|_| self.signals.next()).collect::<Vec<_>>() {
            if heard.signal == libc::SIGCHLD {
                has_ended = true;
            } else {
                self.hear(&heard);
            }
        }
        if has_ended {
            self.bury(self.next);
        }
        let mut is_fine = self.tell();
        while is_fine
            && self.unsaid.is_empty()
            && let Some(stream) = self.control.as_ref().and_then(Control::visitor)
        {
            self.unsaid.push_back(("call".to_owned(), Some(stream)));
            is_fine = self.tell();
        }
    }

    /// Says what the server has room for. Returns whether the system hands everything over.
    fn tell(&mut self) -> bool {
        while let Some((text, stream)) = self.unsaid.front() {
            let given: Vec<_> = stream.iter().map(AsRawFd::as_raw_fd).collect();
            match self.news.give_now(text, &given) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                // It took a second to find that out. The others have their turn before the next one.
                Err(e) if e.raw_os_error() == Some(libc::ETOOMANYREFS) => {
                    let (_, stream) = self.unsaid.pop_front().unwrap_or_default();
                    stream.into_iter().for_each(|stream| turn_away(&stream, &e));
                    return false;
                }
                // If it is gone, its end is the next news here.
                _ => _ = self.unsaid.pop_front(),
            }
        }
        true
    }

    fn hear(&mut self, heard: &Heard) {
        let Heard { signal, sender, is_passed_on, is_for_all } = *heard;
        match signal {
            // Only threads of a server send it, to themselves.
            rules::NEWS => {}
            _ => {
                // Until it hears signals, this ends it. In the moment before it says so, it has heard this one and waits for the word from here.
                if !self.is_up {
                    // SAFETY: the call takes no pointer. The number belongs to our child until we have asked for its end.
                    unsafe { libc::kill(self.server, signal) };
                }
                let text = format!("signal {signal} {sender} {} {}", u8::from(is_passed_on), u8::from(is_for_all));
                // It has not heard the one before yet, so this one tells it nothing new.
                if !self.unsaid.iter().any(|(other, _)| *other == text) {
                    self.unsaid.push_back((text, None));
                    self.unheard.push_back(*heard);
                }
            }
        }
    }

    /// Leaves nothing of the processes that have ended, except of this one: systemd sees how the next server ends only if nobody else asks.
    /// The last one that is known stays as well. Somebody may have taken over from it, and then this process has to go on for that one.
    fn bury(&mut self, but: Option<i32>) {
        // Without /proc, only those that it knows itself are found.
        let all = handover::children().into_iter().chain(self.heirs.clone()).chain([self.server]);
        for child in all.filter(|child| Some(*child) != but) {
            if self.heirs() == [child] {
                continue;
            }
            let mut status = 0;
            // SAFETY: the status has room for what the kernel writes.
            let has_ended = unsafe { libc::waitpid(child, &raw mut status, libc::WNOHANG) } == child;
            if has_ended && child == self.server {
                self.end(status);
            }
            if has_ended {
                self.next = self.next.filter(|&next| next != child);
                self.heirs.retain(|&heir| heir != child);
            }
        }
    }

    /// The server has ended.
    fn end(&mut self, status: i32) -> ! {
        self.control = None;
        if !self.is_followed && !self.heirs().is_empty() {
            keeper::stand_in_with(&self.signals, mem::take(&mut self.unheard), self.heirs());
        }
        leave(status)
    }

    fn answer(&mut self, message: &handover::Message) {
        let (word, rest) = message.text.split_once(' ').unwrap_or((&message.text, ""));
        let mut given: Vec<OwnedFd> = Vec::new();
        let mut answer = Ok(String::new());
        match word {
            "hello" => {}
            "up" => self.is_up = true,
            "heard" => _ = self.unheard.pop_front(),
            "systemd" => self.tell_systemd(rest),
            "next" => answer = self.start_next(&mut given),
            "end" => answer = self.end_next(rest == "soon").map(|status| status.to_string()).ok_or_else(String::new),
            "follow" => {
                // Smaller numbers stand for whole groups of processes, or for all.
                if let Some(next) = rest.parse().ok().filter(|&next: &i32| next > 1) {
                    self.now_next(next);
                }
                self.bury(self.next);
            }
            "errors" => message.sockets.iter().for_each(handover::write_errors_here),
            "pass" => self.pass_on(rest),
            "control" => match Control::open() {
                Ok(control) => self.control = Some(control),
                Err(e) => answer = Err(e.to_string()),
            },
            "silence" => self.control = None,
            _ => answer = Err(format!("nobody may ask for \"{word}\"")),
        }
        let (word, Ok(text) | Err(text)) = (if answer.is_ok() { "yes" } else { "no" }, answer);
        let numbers: Vec<_> = given.iter().map(AsRawFd::as_raw_fd).collect();
        // It waits for an answer, also if this one cannot be handed over. If it is gone, its end is the next news here.
        if let Err(e) = self.questions.give(&format!("{word}\n{text}"), &numbers) {
            if message.text == "next" {
                self.end_next(false);
            }
            let _ = self.questions.give(&format!("no\nthe system does not hand over open files: {e}"), &[]);
        }
    }

    /// Hands on what the server says about itself. Which process comes after it is known here.
    fn tell_systemd(&self, text: &str) {
        let known = ["READY=", "STATUS=", "RELOADING=", "MONOTONIC_USEC=", "STOPPING=", "WATCHDOG="];
        let next = self.next.filter(|&next| state(next).is_some());
        let line = |line: &str| match next {
            Some(next) if line.starts_with("MAINPID=") => Some(format!("MAINPID={next}")),
            _ => known.iter().any(|name| line.starts_with(name)).then(|| line.to_owned()),
        };
        systemd::say_here(&text.lines().filter_map(line).collect::<Vec<_>>().join("\n"));
    }

    fn start_next(&mut self, given: &mut Vec<OwnedFd>) -> Result<String, String> {
        if !self.is_followed {
            keeper::inherit_children();
        }
        let (line, number, said) = self.program.start().map_err(|e| e.to_string())?;
        self.now_next(number as i32);
        given.extend([line.into(), said.into()]);
        Ok(number.to_string())
    }

    fn now_next(&mut self, next: i32) {
        // Each of them is the child of the one before it until that one ends, and only then it comes here. So it counts from now on.
        // SAFETY: the call takes numbers, and no signal goes to anybody.
        let is_gone = |heir| unsafe { libc::kill(heir, 0) } != 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
        self.heirs.retain(|&heir| heir != next && !is_gone(heir));
        self.heirs.push(next);
        self.next = Some(next);
    }

    /// The servers after this one that are here. What they have started is theirs.
    fn heirs(&self) -> Vec<i32> {
        self.heirs.iter().copied().filter(|&heir| state(heir).is_some()).collect()
    }

    fn end_next(&mut self, is_leaving: bool) -> Option<i32> {
        let next = self.next.take()?;
        // Its server is gone, and it only has to hear of that itself before it ends in the same way.
        for _ in (0..200).take_while(|_| is_leaving && state(next) == Some(false)) {
            thread::sleep(Duration::from_millis(5));
        }
        self.heirs.retain(|&heir| heir != next);
        keeper::end_of(next as u32)
    }

    fn pass_on(&self, signal: &str) {
        let wanted = [libc::SIGHUP, libc::SIGUSR1, libc::SIGUSR2, libc::SIGQUIT, libc::SIGTERM, libc::SIGINT];
        let Some(signal) = signal.parse().ok().filter(|signal| wanted.contains(signal)) else { return };
        self.heirs().into_iter().for_each(|heir| keeper::pass_on(heir, signal));
    }
}

/// Says why a command does not reach the server. What it wants was sent already, and has to be read before the end, or it hears nothing.
fn turn_away(mut stream: &UnixStream, why: &io::Error) {
    let _ = stream.set_nonblocking(true);
    let _ = stream.read(&mut [0; 4096]);
    let _ = stream
        .write_all(format!("no\nThe system does not hand over open files: {why}. Type the same command again in a moment.\n").as_bytes());
}

/// Whether a child of this process has ended. Its end can still be asked for. None if it is no child of this one.
pub fn state(child: i32) -> Option<bool> {
    // SAFETY: an answer of zeros is valid, and there is room for the one of the kernel. Zero in it means that nothing has happened yet.
    unsafe {
        let mut about: libc::siginfo_t = std::mem::zeroed();
        let how = libc::WEXITED | libc::WNOHANG | libc::WNOWAIT;
        (libc::waitid(libc::P_PID, child as libc::id_t, &raw mut about, how) == 0).then(|| about.si_pid() != 0)
    }
}

/// Ends in the same way as the server has.
fn leave(status: i32) -> ! {
    if libc::WIFSIGNALED(status) {
        let (signal, nothing) = (libc::WTERMSIG(status), libc::rlimit { rlim_cur: 0, rlim_max: 0 });
        // SAFETY: the limit and the set are there until the calls are over, and an empty set is made of zeros. The server has left its
        // memory on the disk already, if somebody wants to have that.
        unsafe {
            libc::setrlimit(libc::RLIMIT_CORE, &raw const nothing);
            libc::signal(signal, libc::SIG_DFL);
            libc::pthread_sigmask(libc::SIG_SETMASK, &std::mem::zeroed(), std::ptr::null_mut());
            libc::kill(libc::getpid(), signal);
        }
    }
    // The first process of a container is still here, because no such signal reaches it.
    process::exit(keeper::answer(status))
}
