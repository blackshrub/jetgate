//! Looks after the server while the workers serve: it hears signals and commands, takes over what has changed, and ends everything.
use crate::{
    CONNECTIONS, certificates,
    commands::{Place, Start},
    control::{self, Call, Control},
    doors::{Door, Doors},
    epoll, fail,
    log::{self, Log},
    memory, net,
    rights::Rights,
    server::{self, MOST_WORKERS, Shared},
    setup::Live,
    systemd,
};
use config::{model::Address, report::count};
use std::{
    fmt::Write as _,
    fs::{self, File},
    io::{self, Read},
    mem,
    os::fd::{AsRawFd, FromRawFd, RawFd},
    path::{Path, PathBuf},
    process, ptr,
    sync::{Arc, mpsc},
    thread,
    time::{Duration, Instant},
};

/// How long the last answers may take if somebody wants the server to end soon.
const SOON: Duration = Duration::from_secs(5);
/// How long it sleeps while the server ends, and while something is left from an old configuration.
const GLANCE: Duration = Duration::from_millis(20);
const WHILE: Duration = Duration::from_secs(1);

/// The signals that say something to the server, by their names.
const SIGNALS: [(i32, &str); 7] = [
    (libc::SIGHUP, "SIGHUP"),
    (libc::SIGUSR1, "SIGUSR1"),
    (libc::SIGUSR2, "SIGUSR2"),
    (libc::SIGQUIT, "SIGQUIT"),
    (libc::SIGTERM, "SIGTERM"),
    (libc::SIGINT, "SIGINT"),
    (libc::SIGCHLD, "SIGCHLD"),
];

/// Signals wait here until somebody asks for them.
struct Signals(File);

impl Signals {
    /// It has to come before there are other threads, because those take over what this one has.
    fn catch() -> io::Result<Self> {
        // SAFETY: all zeros is a set, and it stays there until the calls are over. The descriptor belongs to nobody else.
        unsafe {
            let mut set = mem::zeroed();
            libc::sigemptyset(&raw mut set);
            SIGNALS.iter().for_each(|(signal, _)| _ = libc::sigaddset(&raw mut set, *signal));
            libc::pthread_sigmask(libc::SIG_BLOCK, &raw const set, ptr::null_mut());
            match libc::signalfd(-1, &raw const set, libc::SFD_NONBLOCK | libc::SFD_CLOEXEC) {
                descriptor @ 0.. => Ok(Self(File::from_raw_fd(descriptor))),
                _ => Err(io::Error::last_os_error()),
            }
        }
    }

    /// The next signal, and who has sent it if that was a process.
    fn next(&self) -> Option<(i32, u32)> {
        let mut said = [0; size_of::<libc::signalfd_siginfo>()];
        (&self.0).read_exact(&mut said).ok()?;
        let number = |at| u32::from_ne_bytes([said[at], said[at + 1], said[at + 2], said[at + 3]]);
        let (signal, sender) = (mem::offset_of!(libc::signalfd_siginfo, ssi_signo), mem::offset_of!(libc::signalfd_siginfo, ssi_pid));
        Some((number(signal) as i32, number(sender)))
    }
}

/// The server on its way to the end.
struct Ending {
    /// Those who are still here then get no more. Without it, everybody gets the whole answer.
    due: Option<Instant>,
    /// It was asked to be quick, so the next one who asks for that has waited long enough.
    is_soon: bool,
    /// Those who wait until it is over.
    calls: Vec<Call>,
}

struct Keeper {
    place: Place,
    /// Where relative paths start.
    base: PathBuf,
    live: Arc<Live>,
    /// Those from before, for as long as somebody still gets an answer from them.
    old: Vec<Arc<Live>>,
    doors: Doors,
    shared: &'static Shared,
    rights: Option<Rights>,
    certificates: Option<certificates::Running>,
    signals: Signals,
    control: Option<Control>,
    /// Where the number of this process stands.
    pid_file: Option<PathBuf>,
    ending: Option<Ending>,
    /// When it has started, and when the configuration was read last.
    since: Instant,
    read: Instant,
    /// Something was wrong with the configuration when somebody last wanted to have it taken over.
    is_refused: bool,
    /// An old configuration or a closed door may still be in use.
    has_rest: bool,
    /// How often systemd wants to hear something, and when it has heard the last.
    pulse: Option<Duration>,
    pulsed: Instant,
}

/// Starts the server, and comes back never.
pub fn run(start: Start) -> ! {
    let Start { place, base, mut live, shown } = start;
    let signals = Signals::catch().unwrap_or_else(|e| fail(format_args!("the system does not hand over signals: {e}")));
    let cores = net::cores();
    let workers = live.config.workers.unwrap_or(cores.len()).clamp(1, MOST_WORKERS);
    live.ports.notes.iter().for_each(|note| eprintln!("{note}"));
    // A folder that somebody only wants to see is often one that nobody else may read.
    let rights = if shown.is_some() { None } else { Rights::find(&live.config).unwrap_or_else(|why| fail(why)) };
    complain(rights.as_ref(), &live, &base).iter().for_each(|text| eprintln!("{text}"));
    net::expect_connections((workers * CONNECTIONS).clamp(4 * CONNECTIONS, 64 * CONNECTIONS));
    let mut doors = Doors::default();
    let ears = doors.open(&mut live, &base, workers, &mut |text| eprintln!("{text}")).unwrap_or_else(|why| fail(why));
    live.lookup.keep_fresh();
    let mut secret = [0; 32];
    if tls::rustls::crypto::aws_lc_rs::default_provider().secure_random.fill(&mut secret).is_err() {
        fail("the system has no random numbers to give, and without them nothing can be kept secret");
    }
    // Used until the process ends.
    let shared: &Shared = match Shared::new(workers, secret) {
        Ok(shared) => Box::leak(Box::new(shared)),
        Err(e) => fail(format_args!("the workers cannot be reached: {e}")),
    };
    let live = Arc::new(live);
    let certificates = certificates::start(live.clone(), None);
    let (is_ready, all_ready) = mpsc::channel::<()>();
    for (number, ears) in ears.into_iter().enumerate() {
        // With a core for each worker, the scheduler could only put two of them on the same one.
        let core = (cores.len() == workers).then(|| cores[number]);
        let (live, rights, is_ready) = (live.clone(), rights.clone(), is_ready.clone());
        let work = move || {
            core.into_iter().for_each(net::stay_on);
            if let Err(e) = server::run(number, live, ears, shared, rights.as_ref(), || drop(is_ready)) {
                fail(format_args!("a worker cannot go on: {e}"));
            }
        };
        if let Err(e) = thread::Builder::new().name(format!("worker {number}")).spawn(work) {
            fail(format_args!("the system has no room for {workers} workers: {e}\nSay how many it should be, for example: workers 2"));
        }
    }
    drop(is_ready);
    // It ends with an error when all of them have what they need.
    let _ = all_ready.recv();
    let control = Control::open().map_err(|e| {
        eprintln!("Commands like \"jetgate reload\" will not find this server: {e}. Signals do: kill -HUP {}", process::id());
    });
    let now = Instant::now();
    let mut keeper = Keeper {
        place,
        base,
        live,
        old: Vec::new(),
        doors,
        shared,
        rights,
        certificates,
        signals,
        control: control.ok(),
        pid_file: None,
        ending: None,
        since: now,
        read: now,
        is_refused: false,
        has_rest: false,
        pulse: systemd::pulse(),
        pulsed: now,
    };
    keeper.write_number().unwrap_or_else(|why| {
        keeper.doors.close();
        fail(why)
    });
    if let Some(folder) = &shown {
        eprintln!("http://localhost:8080 shows the files in {folder}, to this machine only.");
        eprintln!("For others, write this line into a file and start jetgate with that file: :8080 files \"{folder}\"");
    }
    for door in keeper.live.doors.iter().flatten() {
        eprintln!("listening on {}", name(&keeper.live, door));
    }
    systemd::say(&format!("READY=1\nSTATUS={}", keeper.about()));
    net::forget_code();
    keeper.keep()
}

/// What keeps the workers from files that visitors want.
pub fn complain(rights: Option<&Rights>, live: &Live, base: &Path) -> Vec<String> {
    rights.map_or(Vec::new(), |rights| rights.complain(&live.folders(base)))
}

/// How a door is called.
fn name(live: &Live, door: &Door) -> String {
    match (door.address, &live.config.listeners[door.listener].address) {
        (Some(address), _) => format!("{address}{}", if door.has_quic { ", with HTTP/3 too" } else { "" }),
        (None, Address::Unix(path)) => format!("unix:{}", path.display()),
        (None, _) => String::new(),
    }
}

/// A time that somebody can remember.
fn how_long(time: Duration) -> String {
    let seconds = time.as_secs();
    let (days, hours, minutes) = (seconds / 86_400, seconds / 3600 % 24, seconds / 60 % 60);
    let two = |one: u64, name: &str, other: u64, small: &str| {
        let rest = if other > 0 { format!(" and {}", count(other as usize, small)) } else { String::new() };
        count(one as usize, name) + &rest
    };
    match (days, hours, minutes) {
        (0, 0, 0) => count(seconds as usize, "second"),
        (0, 0, _) => count(minutes as usize, "minute"),
        (0, ..) => two(hours, "hour", minutes, "minute"),
        _ => two(days, "day", hours, "hour"),
    }
}

impl Keeper {
    fn keep(mut self) -> ! {
        loop {
            self.wait();
            while let Some((signal, sender)) = self.signals.next() {
                self.hear(signal, sender);
            }
            while let Some(call) = self.control.as_ref().and_then(Control::next) {
                self.obey(call);
            }
            if self.has_rest {
                self.tidy();
            }
            if let Some(ending) = &self.ending
                && (self.shared.clients() == 0 || ending.due.is_some_and(|due| due <= Instant::now()))
            {
                self.finish();
            }
            if self.pulse.is_some_and(|pulse| self.pulsed.elapsed() >= pulse) && self.shared.tell_all(|_| Box::new(|| {})) {
                self.pulsed = Instant::now();
                systemd::say("WATCHDOG=1");
            }
        }
    }

    /// Sleeps until somebody wants something, or there is something to look after.
    fn wait(&self) {
        let pulse = self.pulse.map(|pulse| pulse.saturating_sub(self.pulsed.elapsed()));
        let glance = if self.ending.is_some() { Some(GLANCE) } else { self.has_rest.then_some(WHILE) };
        let time = pulse.into_iter().chain(glance).min().map_or(-1, |time| time.as_millis() as i32 + 1);
        let ask = |descriptor: RawFd| libc::pollfd { fd: descriptor, events: libc::POLLIN, revents: 0 };
        let mut asked = [ask(self.signals.0.as_raw_fd()), ask(self.control.as_ref().map_or(-1, Control::number))];
        // SAFETY: the list is as long as it is said to be.
        unsafe { libc::poll(asked.as_mut_ptr(), asked.len() as u64, time) };
    }

    fn hear(&mut self, signal: i32, sender: u32) {
        let name = SIGNALS.iter().find(|(number, _)| *number == signal).map_or("a signal", |(_, name)| name);
        let because = if sender > 0 { format!("process {sender} has sent {name}") } else { format!("{name} has come") };
        match signal {
            libc::SIGHUP => _ = self.reload(),
            libc::SIGUSR1 => _ = self.reopen(),
            libc::SIGQUIT => self.end(self.live.config.finish, false, &because),
            libc::SIGTERM | libc::SIGINT => self.end(Some(SOON), true, &because),
            // SAFETY: the call takes no pointer. As the first process of a container, this one gets those that nobody else has.
            libc::SIGCHLD => while unsafe { libc::waitpid(-1, ptr::null_mut(), libc::WNOHANG) } > 0 {},
            _ => {}
        }
    }

    fn obey(&mut self, call: Call) {
        let word = call.word.clone();
        let mut call = Some(call);
        let result = match &*word {
            control::WHO => Ok(self.place.path.display().to_string()),
            "reload" => self.reload(),
            "reopen" => self.reopen(),
            "status" => Ok(self.status()),
            word @ ("stop" | "quit") => {
                let is_soon = word == "stop";
                let because = format!("somebody has said \"jetgate {word}\"");
                self.end(if is_soon { Some(SOON) } else { self.live.config.finish }, is_soon, &because);
                return self.ending.iter_mut().for_each(|ending| ending.calls.extend(call.take()));
            }
            word => Err(format!("This server is of version {} and does not know \"{word}\".\n", env!("CARGO_PKG_VERSION"))),
        };
        call.into_iter().for_each(|call| call.answer(&result));
    }

    /// Takes over the configuration as it is now. If something is wrong with it, everything stays as it was.
    fn reload(&mut self) -> Result<String, String> {
        if self.ending.is_some() {
            return Err("The server ends right now, so nothing new is taken over.\n".to_owned());
        }
        systemd::say_reloading();
        let result = self.change();
        self.is_refused = result.is_err();
        let (Ok(text) | Err(text)) = &result;
        eprint!("{text}");
        systemd::say(&format!("READY=1\nSTATUS={}", self.about()));
        // The files were read, and most of what that took is free again.
        memory::trim();
        net::forget_code();
        result
    }

    fn change(&mut self) -> Result<String, String> {
        let mut found = self.place.read();
        let Some(mut live) = found.prepare(false, Some(&self.live)) else {
            return Err(found.checked.report(&found.path, false));
        };
        let mut said = String::new();
        let workers = self.shared.loads.len();
        let ears = self
            .doors
            .open(&mut live, &found.base, workers, &mut |text| _ = writeln!(said, "{text}"))
            .map_err(|why| format!("{why}\nThe server goes on as before.\n"))?;
        // Nothing can go wrong any more.
        let closed = complain(self.rights.as_ref(), &live, &found.base);
        live.ports.notes.iter().chain(&closed).for_each(|note| _ = writeln!(said, "{note}"));
        live.resize_stores();
        let live = Arc::new(live);
        self.certificates = certificates::start(live.clone(), self.certificates.take());
        let is_heard = self.shared.change(&live, ears);
        let old = mem::replace(&mut self.live, live);
        (self.base, self.read, self.has_rest) = (found.base, Instant::now(), true);
        if let Err(why) = self.write_number() {
            let _ = writeln!(said, "{why}");
        }
        let _ = writeln!(said, "{} is in use as it is now: {}.", self.place.path.display(), self.about());
        self.compare(&old, &mut said);
        self.old.push(old);
        if !is_heard {
            let _ = writeln!(said, "Some of the workers have not answered for a while. If that stays so, start the server again.");
        }
        Ok(said)
    }

    /// Says what is different, as far as somebody would look for it.
    fn compare(&self, old: &Live, said: &mut String) {
        for (number, door) in self.live.doors.iter().enumerate() {
            match (old.door_at(number), door) {
                (None, Some(door)) => _ = writeln!(said, "listening on {}", name(&self.live, door)),
                (Some(door), None) => _ = writeln!(said, "no longer listening on {}", name(old, door)),
                (Some(before), Some(door)) if before.has_quic != door.has_quic => {
                    let _ =
                        writeln!(said, "listening on {}{}", name(&self.live, door), if door.has_quic { "" } else { ", without HTTP/3" });
                }
                _ => {}
            }
        }
        for (is_changed, what) in
            [(old.config.workers != self.live.config.workers, "workers"), (old.config.user != self.live.config.user, "user")]
        {
            if is_changed {
                let _ = writeln!(said, "What stands behind \"{what}\" counts from the next start on.");
            }
        }
    }

    /// Goes on in new files, after somebody has moved the logs away.
    fn reopen(&self) -> Result<String, String> {
        // What has happened until now belongs into the old ones.
        self.shared.write_logs();
        let mut logs: Vec<&Log> = Vec::new();
        for log in self.old.iter().chain([&self.live]).flat_map(|live| &live.logs) {
            if logs.iter().all(|known| known.path() != log.path()) {
                logs.push(log);
            }
        }
        let wrong = logs.iter().filter_map(|log| log.reopen().err().map(|e| log::trouble(log.path(), &e)));
        let wrong = wrong.fold(String::new(), |all, one| format!("{all}{one}. Until then, it goes on in the old file.\n"));
        if !wrong.is_empty() {
            eprint!("{wrong}");
            return Err(wrong);
        }
        Ok(format!("{} opened again.\n", if logs.len() == 1 { "1 log was".to_owned() } else { format!("{} logs were", logs.len()) }))
    }

    fn about(&self) -> String {
        let doors = self.live.doors.iter().flatten().count();
        let addresses = if doors == 1 { "1 address".to_owned() } else { format!("{doors} addresses") };
        format!("{} on {addresses}", count(self.live.config.sites.len(), "site"))
    }

    fn status(&self) -> String {
        let mut out = format!(
            "jetgate {} runs as process {}, for {} now.\n\n",
            env!("CARGO_PKG_VERSION"),
            process::id(),
            how_long(self.since.elapsed())
        );
        let doors: Vec<String> = self.live.doors.iter().flatten().map(|door| name(&self.live, door)).collect();
        let user = self.rights.as_ref().map_or(String::new(), |rights| format!(", as the user {}", rights.name));
        let ways = if epoll::why().is_some() { "epoll" } else { "io_uring" };
        let rows = [
            ("Configuration", format!("{}, read {} ago", self.place.path.display(), how_long(self.read.elapsed()))),
            ("Sites", self.live.config.sites.len().to_string()),
            ("Listening on", doors.join("\n                 ")),
            ("Workers", format!("{}{user}, with {ways}", self.shared.loads.len())),
            ("Connections", self.shared.clients().to_string()),
        ];
        rows.iter().for_each(|(what, how)| _ = writeln!(out, "  {what:<15}{how}"));
        let used = self.old.iter().filter(|live| Arc::strong_count(live) > 1).count();
        if used > 0 {
            let _ = writeln!(out, "\nSome visitors still get answers that began with {} before this one.", count(used, "configuration"));
        }
        if self.is_refused {
            let path = self.place.path.display();
            let _ = writeln!(out, "\nThe configuration was changed since then, but not taken over. See why with: jetgate check {path}");
        }
        if let Some(ending) = &self.ending {
            let time = ending.due.map(|due| format!(", for {} at most", how_long(due.saturating_duration_since(Instant::now()))));
            let _ = writeln!(out, "\nIt ends as soon as everybody has the whole answer{}.", time.unwrap_or_default());
        }
        out
    }

    /// Writes down the number of this process, where scripts look for it.
    fn write_number(&mut self) -> Result<(), String> {
        let wanted = self.live.config.pid_file.as_ref().map(|path| self.base.join(path));
        if self.pid_file == wanted {
            return Ok(());
        }
        self.remove_number();
        if let Some(path) = &wanted {
            fs::write(path, format!("{}\n", process::id())).map_err(|e| trouble(path, &e))?;
        }
        self.pid_file = wanted;
        Ok(())
    }

    fn remove_number(&mut self) {
        let Some(path) = self.pid_file.take() else { return };
        // Another one may have started since then.
        if fs::read_to_string(&path).is_ok_and(|text| text.trim() == process::id().to_string()) {
            let _ = fs::remove_file(path);
        }
    }

    /// Gives back what only old configurations have needed.
    fn tidy(&mut self) {
        let before = self.old.len();
        self.old.retain(|live| Arc::strong_count(live) > 1);
        if self.old.len() < before {
            memory::trim();
        }
        self.has_rest = self.doors.tidy() || !self.old.is_empty();
    }

    /// Lets nobody in any more, and ends the server when everybody has the last answer, or after this time.
    fn end(&mut self, limit: Option<Duration>, is_soon: bool, because: &str) {
        let now = Instant::now();
        let due = limit.map(|limit| now + limit);
        if let Some(ending) = &mut self.ending {
            // Whoever says it twice does not want to wait.
            let due = if is_soon && ending.is_soon { Some(now) } else { due };
            ending.due = ending.due.into_iter().chain(due).min();
            ending.is_soon |= is_soon;
            return;
        }
        self.ending = Some(Ending { due, is_soon, calls: Vec::new() });
        systemd::say("STOPPING=1");
        eprintln!("ending, because {because}");
        self.doors.close();
        self.certificates.iter().for_each(certificates::Running::stop);
        self.shared.end();
        let left = self.shared.clients();
        if left > 0 {
            let time = limit.map_or(String::new(), |limit| format!(", for {} at most", how_long(limit)));
            eprintln!("{} may still get their answers{time}", count(left, "visitor"));
        }
    }

    fn finish(&mut self) -> ! {
        self.shared.write_logs();
        self.remove_number();
        for call in self.ending.iter_mut().flat_map(|ending| mem::take(&mut ending.calls)) {
            call.answer_at_the_end("The server has ended.\n");
        }
        // SAFETY: nobody else has anything left to do, and what the libraries would tidy up goes back to the system by itself.
        unsafe { libc::_exit(0) }
    }
}

/// What to say about a file for the number of the process that cannot be written.
pub fn trouble(path: &std::path::Path, error: &io::Error) -> String {
    let cure = "Start jetgate as root, or write another path behind \"pid-file\"";
    format!("the number of the process cannot be written to {}: {error}. {cure}", path.display())
}
