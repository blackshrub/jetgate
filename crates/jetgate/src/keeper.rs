//! Looks after the server while the workers serve: it hears signals and commands, takes over what has changed, and ends everything.
mod apps;
pub mod changes;
mod heir;
mod pages;

use crate::{
    CONNECTIONS,
    application::{health, sticky},
    careless, certificates, clock,
    commands::{Found, Place, Start},
    containers,
    control::{self, Call, Control},
    crew, depot,
    doors::{Door, Doors, MORE_FILES},
    drive, epoll,
    exchange::purge,
    fail, faults,
    guard::{self, News},
    handover::{self, Gift, Line, Older, Program},
    issuers, links, log, mates, memory, net, numbers, records,
    rights::Rights,
    rules::{self, Wish},
    say,
    server::{self, Job, MOST_WORKERS, Shared},
    setup::Live,
    spool, systemd, udp, why,
};
use changes::{Changes, Files};
use config::{
    model::Address,
    report::{Own, count},
};
use heir::{Heir, PASSED_ON, Stage, TRIAL};
pub use heir::{end_of, inherit_children, pass_on};
use pages::{Coming, Kept, Moving};
use std::{
    collections::{HashSet, VecDeque},
    fmt::Write as _,
    fs::{self, File},
    io::{self, Read, Write as _},
    mem,
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    process, ptr,
    sync::{Arc, mpsc},
    thread,
    time::{Duration, Instant},
};

/// How long the last answers may take if somebody wants the server to end soon.
const SOON: Duration = Duration::from_secs(5);
/// How long the end waits for records of an order that are still in the DNS. Without one it waits for nothing.
const RECORDS: Duration = Duration::from_secs(10);
/// How long it sleeps while the server ends, and while something is left from an old configuration.
const GLANCE: Duration = Duration::from_millis(20);
const WHILE: Duration = Duration::from_secs(1);

/// The signals that say something to the server, by their names.
const SIGNALS: [(i32, &str); 8] = [
    (libc::SIGHUP, "SIGHUP"),
    (libc::SIGUSR1, "SIGUSR1"),
    (libc::SIGUSR2, "SIGUSR2"),
    (libc::SIGQUIT, "SIGQUIT"),
    (libc::SIGTERM, "SIGTERM"),
    (libc::SIGINT, "SIGINT"),
    (libc::SIGCHLD, "SIGCHLD"),
    (rules::NEWS, "SIGURG"),
];

/// The terminal has sent it, or the kernel for another reason. Libc has no name for this.
const SI_KERNEL: i32 = 0x80;

/// Signals wait here until somebody asks for them.
pub struct Signals(File);

/// A signal that has come.
#[derive(Clone, Copy)]
pub struct Heard {
    pub signal: i32,
    /// Who has sent it, if that was a process.
    pub sender: u32,
    /// A server before this one has got it too.
    pub is_passed_on: bool,
    /// All processes in front of the same terminal get it without help.
    pub is_for_all: bool,
}

impl Signals {
    /// It has to come before there are other threads, because those take over what this one has.
    pub fn catch() -> io::Result<Self> {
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

    pub fn number(&self) -> RawFd {
        self.0.as_raw_fd()
    }

    pub fn next(&self) -> Option<Heard> {
        let mut said = [0; size_of::<libc::signalfd_siginfo>()];
        (&self.0).read_exact(&mut said).ok()?;
        // SAFETY: it is made of numbers, for which all bytes are valid.
        let said: libc::signalfd_siginfo = unsafe { mem::transmute(said) };
        let is_passed_on = said.ssi_code == libc::SI_QUEUE && said.ssi_ptr == PASSED_ON as u64;
        Some(Heard { signal: said.ssi_signo as i32, sender: said.ssi_pid, is_passed_on, is_for_all: said.ssi_code == SI_KERNEL })
    }

    /// Sleeps until one comes.
    fn wait(&self) {
        let mut asked = libc::pollfd { fd: self.0.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: the list has one entry.
        unsafe { libc::poll(&raw mut asked, 1, -1) };
    }
}

/// The server on its way to the end.
struct Ending {
    /// Those who are still here then get no more. Without it, everybody gets the whole answer.
    due: Option<Instant>,
    /// It was asked to be quick, so the next one who asks for that has waited long enough.
    is_soon: bool,
    /// Another server has taken over, so nobody is in a hurry.
    is_leaving: bool,
    /// Those who wait until it is over.
    calls: Vec<Call>,
}

/// The first time of a server that has taken over. The one before it goes on if it ends within this time.
struct Trial {
    /// The process of the one before.
    from: u32,
    until: Instant,
}

struct Keeper {
    place: Place,
    changes: Changes,
    program: Program,
    /// Where relative paths start.
    base: PathBuf,
    live: Arc<Live>,
    /// Those from before, for as long as somebody still gets an answer from them.
    old: Vec<Arc<Live>>,
    closing: depot::Closing,
    doors: Doors,
    shared: &'static Shared,
    rights: Option<Rights>,
    certificates: Option<certificates::Running>,
    issuers: Option<certificates::Running>,
    rules: Option<certificates::Running>,
    containers: Option<containers::Running>,
    /// The configuration without the sites of containers, as it was read.
    own: Option<Own>,
    mates: Option<mates::Running>,
    files: certificates::Files,
    signals: Signals,
    control: Option<Control>,
    /// Where the number of this process stands.
    pid_file: Option<PathBuf>,
    /// Where the messages of a server in the background go.
    messages: Option<PathBuf>,
    is_daemon: bool,
    original_errors: Option<File>,
    ending: Option<Ending>,
    /// The servers before this one that still have visitors.
    older: Vec<Older>,
    trial: Option<Trial>,
    heir: Option<Heir>,
    /// The cache on its way to the server that takes over, and its place on the disk while no server runs.
    moving: Option<Moving>,
    kept: Option<Kept>,
    /// Whoever watches over the servers, like systemd, looks at this one.
    is_main: bool,
    /// It may end when it likes, because somebody stands where the first server stood, or systemd knows the next one.
    is_followed: bool,
    /// Why the last server that has taken over is gone again.
    fallen: Option<String>,
    /// How the server after this one has ended.
    status: Option<i32>,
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

/// Starts the server, and comes back never. With a line, it takes the place of the server at the other end.
pub fn run(start: Start, line: Option<Line>) -> ! {
    crate::rights::give_up_the_rest();
    crate::rights::close_new_files();
    faults::serve();
    let Start { place, files: read, own, base, mut live, shown, program, messages, is_daemon, caller, .. } = start;
    say::as_json(live.config.messages_json);
    memory::allow(live.config.memory);
    let signals = Signals::catch().unwrap_or_else(|e| fail(format_args!("the system does not hand over signals: {e}")));
    guard::is_up();
    let workers = live.config.workers.unwrap_or_else(net::usual_workers).clamp(1, MOST_WORKERS);
    live.notes().for_each(|note| say::warning!("{note}"));
    careless::state(&certificates::state()).into_iter().for_each(|note| say::warning!("{note}"));
    mates::find(&live).unwrap_or_else(|why| fail(why));
    // Each worker needs open files from its first moment on, and this is faster before there are other threads.
    net::expect_connections((workers * CONNECTIONS).clamp(4 * CONNECTIONS, 64 * CONNECTIONS));
    // A folder that somebody only wants to see is often one that nobody else may read.
    let rights = if shown.is_some() { None } else { Rights::find(&live.config).unwrap_or_else(|why| fail(why)) };
    if let Some(rights) = &rights {
        firewall::inspect::prepare_with(crate::rights::prepare);
        crew::stay(rights)
            .unwrap_or_else(|e| fail(format_args!("no thread can start as the user {}: {e}\n{}", rights.name, crew::MORE_THREADS)));
    }
    let staff = hire(workers, rights.as_ref());
    complain(rights.as_ref(), &live, &base).iter().for_each(|text| say::warning!("{text}"));
    let mut gift = line.as_ref().map(|line| Gift::receive(line).unwrap_or_else(|why| fail(why)));
    let until = Instant::now() + pages::PATIENCE;
    let left = || until.saturating_duration_since(Instant::now());
    let coming = line.as_ref().and_then(|line| Coming::ask(line, &live));
    let mut doors = gift.as_mut().map_or_else(Doors::default, |gift| mem::take(&mut gift.doors));
    doors.open(&mut live, &base, workers, &mut |text| say::warning!("{text}")).unwrap_or_else(|why| fail(why));
    let taken = doors.taken();
    // Nobody else serves these addresses now.
    if gift.is_none() {
        depot::start(&live, rights.as_ref(), None);
    }
    let kept = if gift.is_none() { Kept::begin(&place.path, &live, true) } else { None };
    live.lookup.keep_fresh();
    let mut secret = [0; 32];
    if let Some(gift) = &gift {
        secret = gift.secret;
        tls::use_ticket_seed(gift.seed);
    } else if tls::rustls::crypto::aws_lc_rs::default_provider().secure_random.fill(&mut secret).is_err() {
        fail("the system has no random numbers to give, and without them nothing can be kept secret");
    }
    // Used until the process ends.
    let shared: &Shared = match Shared::new(workers, secret, gift.as_ref().map_or(0, |gift| gift.generation)) {
        Ok(shared) => Box::leak(Box::new(shared)),
        Err(e) if e.raw_os_error() == Some(libc::EMFILE) => fail(format_args!("the workers cannot be reached: {e}\n{MORE_FILES}")),
        Err(e) => fail(format_args!("the workers cannot be reached: {e}")),
    };
    apps::remember(&place.path, &live.config);
    let live = Arc::new(live);
    numbers::note_configuration(true);
    let certificates = certificates::start(live.clone(), &base, None);
    let issuers = issuers::start(&live, None);
    let rules = rules::start(&live, None);
    let containers = containers::start(&live, None);
    let mates = mates::start(&live, None);
    let files = certificates::Files::new(&live, &base);
    sticky::prepare(&live.config);
    let (is_ready, all_ready) = mpsc::channel::<()>();
    for worker in staff {
        // One that is not there any more has already said why.
        let _ = worker.send(Job { live: live.clone(), shared, ready: is_ready.clone() });
    }
    drop(is_ready);
    // It ends with an error when all of them have what they need.
    let _ = all_ready.recv();
    if gift.is_some() {
        let coming = coming.map(|coming| coming.wait(left()));
        depot::start(&live, rights.as_ref(), coming.as_ref());
    }
    // So that no application is asked for a page that is on the disk. Until then, visitors are answered by the server before, or they wait.
    let _ = depot::known(&live)(left());
    if let (Some(line), Some(gift)) = (&line, &gift) {
        let mut words: String = taken.iter().map(|number| format!(" {number}")).collect();
        words.extend(udp::addresses(&live).iter().map(|address| format!(" udp://{address}")));
        let mut answer = line.say(&format!("ready{words} locks")).and_then(|()| line.hear());
        while let Ok(Some(message)) = &answer
            && let Some(list) = message.text.strip_prefix("locks\n")
        {
            drive::hear_locks(list);
            answer = line.hear();
        }
        if !matches!(answer, Ok(Some(message)) if message.text == "go") {
            fail("the server that was here before has not let this one take over");
        }
        handover::write_errors_to(&gift.errors);
        doors.grow(&live, workers);
    }
    let original_errors =
        if caller.is_some() { handover::original_errors() } else { gift.as_mut().and_then(|gift| gift.original_errors.take()) };
    shared.listen(doors.ears(workers));
    let control = open_control().unwrap_or_else(|e| {
        say::warning!("Commands like \"jetgate reload\" will not find this server: {e}. Signals do: kill -HUP {}", guard::number());
        None
    });
    let now = Instant::now();
    let messages = messages.or_else(|| gift.as_mut().and_then(|gift| gift.kept_log.take()));
    let is_main = gift.is_none();
    // Only the first server has somebody who waits for it. If that is systemd, it can be told to look at another one, but the first process
    // of a container cannot leave, whoever watches over it.
    let is_followed = !is_main || (systemd::is_there() && guard::number() != 1);
    let mut older = Vec::new();
    let mut trial = None;
    if let (Some(line), Some(gift)) = (line, gift) {
        older = gift.older;
        older.push(Older::new(gift.from, gift.generation.wrapping_sub(1), line));
        trial = Some(Trial { from: gift.from, until: now + TRIAL });
    }
    let mut keeper = Keeper {
        changes: Changes::new(place.clone()),
        place,
        program,
        base,
        live,
        old: Vec::new(),
        closing: depot::Closing::default(),
        doors,
        shared,
        rights,
        certificates,
        issuers,
        rules,
        containers,
        own,
        mates,
        files,
        signals,
        control,
        pid_file: None,
        messages,
        is_daemon,
        original_errors,
        ending: None,
        older,
        trial,
        heir: None,
        moving: None,
        kept,
        is_main,
        is_followed,
        fallen: None,
        status: None,
        since: now,
        read: now,
        is_refused: false,
        has_rest: false,
        pulse: if is_main { systemd::pulse() } else { None },
        pulsed: now,
    };
    if let Err(why) = keeper.write_number() {
        // Whoever has taken over already does not leave because of a file.
        if is_main {
            keeper.doors.close();
            fail(why);
        }
        say::warning!("{why}");
    }
    keeper.tell_older(&format!("now {}", guard::number()));
    if let Some(folder) = &shown {
        say::info!("http://localhost:8080 shows the files in {folder}, to this machine only.");
        say::info!("For others, write this line into a file and start jetgate with that file: :8080 files \"{folder}\"");
    }
    for door in keeper.live.doors.iter().flatten() {
        say::info!("listening on {}", name(&keeper.live, door));
    }
    for address in udp::addresses(&keeper.live) {
        say::info!("listening on udp://{address}");
    }
    keeper.notify(&format!("READY=1\nSTATUS={}", keeper.about()));
    keeper.changes.keep(read, "start".to_owned());
    if shown.is_none() {
        why::open(apps::file(why::STORE, &keeper.place.path));
    }
    if keeper.is_daemon
        && (caller.is_some() || !keeper.messages.as_deref().is_some_and(handover::writes_errors_to))
        && let Err(why) = keeper.write_messages()
    {
        say::warning!("{why}. They go on here");
    }
    if let Some(caller) = caller {
        // Whoever has waited for less than this has nothing to miss.
        let _ = caller.say("ready");
    }
    keeper.keep()
}

/// Starts the workers. Each has already become whoever it is to be when this is over, and waits for its job.
fn hire(workers: usize, rights: Option<&Rights>) -> Vec<mpsc::Sender<Job>> {
    let cores = net::cores();
    let (is_there, all_there) = mpsc::channel::<()>();
    let hire = |number| {
        // With a core for each worker, the scheduler could only put two of them on the same one.
        let core = (cores.len() == workers).then(|| &cores[number..=number]);
        let (rights, is_there, (give, job)) = (rights.cloned(), is_there.clone(), mpsc::channel());
        let work = move || {
            core.into_iter().for_each(net::stay_on);
            match faults::only(|| server::run(number, rights.as_ref(), is_there, &job)) {
                Some(Ok(())) => {}
                Some(Err(e)) if e.raw_os_error() == Some(libc::EMFILE) => fail(format_args!("a worker cannot start: {e}\n{MORE_FILES}")),
                Some(Err(e)) => fail(format_args!("a worker cannot go on: {e}")),
                None => fail("a worker cannot go on after this fault"),
            }
        };
        let worker = thread::Builder::new().name(format!("worker {number}")).stack_size(net::STACK);
        if let Err(e) = worker.spawn(work) {
            fail(format_args!("the system has no room for {workers} workers: {e}\nSay how many it should be, for example: workers 2"));
        }
        give
    };
    let staff = (0..workers).map(hire).collect();
    drop(is_there);
    // It ends with an error when all of them have become who they are.
    let _ = all_there.recv();
    staff
}

/// Stands where the first server stood, until the last one after it has ended.
pub fn stand_in() -> ! {
    let signals = Signals::catch().unwrap_or_else(|e| fail(format_args!("the system does not hand over signals: {e}")));
    stand_in_with(&signals, VecDeque::new(), Vec::new())
}

/// `unheard` are the signals that have come before, and that no server has heard. `heirs` are the servers after this one that are known.
pub fn stand_in_with(signals: &Signals, unheard: VecDeque<Heard>, heirs: Vec<i32>) -> ! {
    process::exit(answer(heir::stand_in(signals, unheard, heirs)))
}

/// Where commands come in, if this process hears them itself.
fn open_control() -> Result<Option<Control>, String> {
    if guard::is_there() { guard::open_control().map(|()| None) } else { Control::open().map(Some).map_err(|e| e.to_string()) }
}

/// What a process says at its end if it has ended like this one.
pub fn answer(status: i32) -> i32 {
    if libc::WIFSIGNALED(status) { 128 + libc::WTERMSIG(status) } else { libc::WEXITSTATUS(status) }
}

/// What keeps the workers from files that visitors want, and from making their own.
pub fn complain(rights: Option<&Rights>, live: &Live, base: &Path) -> Vec<String> {
    let look = || {
        let mut all: Vec<_> = live.depots.iter().flatten().filter_map(|depot| depot.complain()).collect();
        all.extend(live.needs_files().then(|| spool::check(&live.temporary)).flatten());
        all.extend(live.record_folders(base).iter().filter_map(|folder| records::check(folder)));
        all
    };
    let Some(rights) = rights else { return look() };
    let checks = [rights.complain(&live.folders(base)), rights.with(look)];
    let unknown = checks.iter().any(Option::is_none).then(|| {
        format!(
            "It is not known whether the user {} can use all folders of this configuration, because a check could not run. {}",
            rights.name,
            crew::MORE_THREADS
        )
    });
    checks.into_iter().flatten().flatten().chain(unknown).collect()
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
pub fn how_long(time: Duration) -> String {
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
    /// Looks after the server until it ends. While nobody wants anything, only this small part of the program has to be in memory: what
    /// has started the server is given back, and what comes after the waiting is loaded when it is needed.
    #[inline(never)]
    fn keep(mut self) -> ! {
        // The workers have only just begun to listen, and what that needs belongs to the start too.
        self.shared.tell_all(|_| Box::new(|| {}));
        net::forget_start();
        loop {
            self.wait();
            self.look();
        }
    }

    #[inline(never)]
    fn look(&mut self) {
        while let Some(heard) = self.signals.next() {
            // Whoever wants something of a server with a guard says it to that one. Here it would count twice, except for what only says that
            // there is something to look at.
            if !guard::is_there() || matches!(heard.signal, libc::SIGCHLD | rules::NEWS) {
                self.hear(&heard);
            }
        }
        while let Some(news) = guard::news() {
            match news {
                News::Signal(heard) => self.hear(&heard),
                // It came in the moment in which the next server took over, and that one would hear nothing of it.
                News::Call(stream) if self.ending.as_ref().is_some_and(|ending| ending.is_leaving) => {
                    let why = "Another server has just taken over. Type the same command again.\n".to_owned();
                    Call::of(stream).into_iter().for_each(|call| call.answer(&Err(why.clone())));
                }
                News::Call(stream) => Call::of(stream).into_iter().for_each(|call| self.obey(call)),
            }
        }
        self.hear_heir();
        // Those from before belong to the next server when it has taken over.
        if self.ending.as_ref().is_none_or(|ending| !ending.is_leaving) {
            self.hear_older();
        }
        while let Some(call) = self.control.as_ref().and_then(Control::next) {
            self.obey(call);
        }
        if self.has_rest {
            self.tidy();
        }
        self.look_at_trial();
        if self.files.time().is_some_and(|time| time.is_zero()) {
            self.look_at_files();
        }
        if self.is_done() {
            self.finish();
        }
        if self.pulse.is_some_and(|pulse| self.pulsed.elapsed() >= pulse) && self.shared.tell_all(|_| Box::new(|| {})) {
            self.pulsed = Instant::now();
            self.notify("WATCHDOG=1");
        }
    }

    /// Tells systemd something, if it looks at this server and not at the next one.
    fn notify(&self, state: &str) {
        if self.is_main {
            systemd::say(state);
        }
    }

    /// Sleeps until somebody wants something, or there is something to look after.
    fn wait(&self) {
        let pulse = self.pulse.map(|pulse| pulse.saturating_sub(self.pulsed.elapsed()));
        let trial = self.trial.as_ref().map(|trial| trial.until.saturating_duration_since(Instant::now()));
        let glance = match &self.ending {
            Some(ending) if !ending.is_leaving => Some(GLANCE),
            Some(_) => Some(WHILE),
            None => self.has_rest.then_some(WHILE),
        };
        let times = [pulse, trial, glance, self.heir_time(), self.files.time()];
        let time = times.into_iter().flatten().min().map_or(-1, |time| time.as_millis() as i32 + 1);
        let ask = |descriptor: RawFd| libc::pollfd { fd: descriptor, events: libc::POLLIN, revents: 0 };
        let mut asked = vec![ask(self.signals.0.as_raw_fd())];
        asked.extend(self.control.as_ref().map(Control::number).or_else(guard::news_line).map(ask));
        asked.extend(self.heir_line().map(|line| ask(line.number())));
        if self.ending.as_ref().is_none_or(|ending| !ending.is_leaving) {
            asked.extend(self.older.iter().map(|older| ask(older.line.number())));
        }
        // SAFETY: the list is as long as it is said to be.
        unsafe { libc::poll(asked.as_mut_ptr(), asked.len() as u64, time) };
    }

    fn hear(&mut self, heard: &Heard) {
        let Heard { signal, sender, .. } = *heard;
        let name = SIGNALS.iter().find(|(number, _)| *number == signal).map_or("a signal", |(_, name)| name);
        let because = if sender > 0 { format!("process {sender} has sent {name}") } else { format!("{name} has come") };
        let mut is_heard = false;
        if let Some(heir) = &mut self.heir
            && !matches!(signal, libc::SIGCHLD | rules::NEWS)
        {
            if heir.stage == Stage::Starting {
                heir.has_to_reopen |= signal == libc::SIGUSR1;
            } else if !heard.is_for_all {
                if guard::is_there() {
                    guard::pass_on(signal)
                } else {
                    pass_on(heir.number as i32, signal)
                }
                is_heard = matches!(signal, libc::SIGHUP | libc::SIGUSR1 | libc::SIGUSR2);
            }
        }
        match signal {
            _ if is_heard => {}
            libc::SIGHUP => _ = self.reload("signal"),
            libc::SIGUSR1 => _ = self.reopen(),
            libc::SIGUSR2 => self.restart(None),
            rules::NEWS => match containers::news() {
                Some(sites) => {
                    self.change_containers(&sites);
                    // Both may come with the same signal.
                    if rules::has_news() {
                        rules::apply(|| self.change_rules());
                    }
                }
                None => rules::apply(|| self.change_rules()),
            },
            // Whoever got it before this one has got it only once.
            _ if heard.is_passed_on && self.ending.as_ref().is_some_and(|ending| !ending.is_leaving) => {}
            libc::SIGQUIT => self.end(self.live.config.finish, false, &because),
            libc::SIGTERM | libc::SIGINT => self.end(Some(SOON), true, &because),
            libc::SIGCHLD => self.bury(),
            _ => {}
        }
    }

    /// Leaves nothing of the processes that have ended. As the first process of a container, or the first of several servers, this one gets
    /// those that nobody else has. How the next server has ended is asked for when its line ends.
    fn bury(&self) {
        Self::bury_children(self.heir.as_ref().map(|heir| heir.number as i32));
    }

    fn bury_children(heir: Option<i32>) {
        for child in handover::children().into_iter().filter(|child| Some(*child) != heir) {
            // SAFETY: discard only results left to this thread. A worker still needs the result of its own program.
            unsafe { libc::waitpid(child, ptr::null_mut(), libc::WNOHANG | libc::__WNOTHREAD) };
        }
    }

    fn obey(&mut self, call: Call) {
        let word = call.word.clone();
        let mut call = Some(call);
        let who = || call.as_ref().map(Call::who).unwrap_or_default();
        let result = match &*word {
            control::WHO => Ok(self.place.path.display().to_string()),
            "reload" => self.reload(&who()),
            "changes" => self.changes.list(),
            "reopen" => self.reopen(),
            "status" => Ok(self.status()),
            "certificates" => {
                self.look_at_files();
                certificates::list(&self.live, clock::since_1970() / 1000)
            }
            "authority" => certificates::authority(&self.live),
            "apps" => self.apps(false),
            "apps json" => self.apps(true),
            "top" => {
                let applications = self.apps_lines();
                if let Some(call) = call {
                    numbers::answer(call, self.shared, applications);
                }
                return;
            }
            word @ ("rules" | "rules json") => rules::list(&self.live, word == "rules json"),
            "why" => return call.into_iter().for_each(|call| why::answer(call, None)),
            "rules now" => return self.wish(Wish::Now, call),
            "rules back" => return self.wish(Wish::Back, call),
            "rules off" => return self.wish(Wish::Off, call),
            "rules on" => return self.wish(Wish::On, call),
            "restart" => return self.restart(call),
            word @ ("stop" | "quit") => {
                let is_soon = word == "stop";
                let because = format!("somebody has said \"jetgate {word}\"");
                self.end(if is_soon { Some(SOON) } else { self.live.config.finish }, is_soon, &because);
                return self.ending.iter_mut().for_each(|ending| ending.calls.extend(call.take()));
            }
            word => match word.split_once(' ') {
                Some(("purge", page)) => {
                    let mut said = purge::by_name(&self.live, page.trim());
                    if !depot::noting(&self.live)(Duration::from_secs(5)) {
                        said.push_str("The disk has not noted it yet. If the server crashed right now, old pages could come back.\n");
                    }
                    Ok(said)
                }
                Some(("changes", number)) => self.changes.one(number),
                Some(("why", number)) if let Ok(number) = number.parse() => {
                    return call.into_iter().for_each(|call| why::answer(call, Some(number)));
                }
                Some(("allow", number)) => self.changes.settled().allow(number, &who(), |who| self.reload(who)),
                Some(("back", number)) => self.back(number, &who()),
                Some(("back-try", number)) => self.changes.back_try(number, (&self.live.config.secrets, &self.base)),
                Some(("pause", address)) => self.pause(address, false),
                Some(("pause-anyway", address)) => self.pause(address, true),
                Some(("resume", address)) => self.resume(address),
                Some(("end", address)) => self.end_there(address),
                Some(("busy", address)) => self.busy(address),
                Some(("well", address)) => self.is_well(address),
                _ => Err(format!("This server is of version {} and does not know \"{word}\".\n", env!("CARGO_PKG_VERSION"))),
            },
        };
        call.into_iter().for_each(|call| call.answer(&result));
    }

    /// Hands a command over to the thread that looks after the rules. Without that thread, the reason is the answer.
    fn wish(&self, wish: Wish, call: Option<Call>) {
        let Some(call) = call else { return };
        let why = match &self.rules {
            _ if self.ending.is_some() || self.heir.is_some() => "The server ends or starts anew right now. Try it again in a moment.",
            _ if self.live.renewed.is_empty() => rules::UNUSED,
            _ if self.live.config.keeps_rules && matches!(wish, Wish::Now | Wish::On) => {
                "The configuration says \"rules update off\". Remove this line first, and take that over with: jetgate reload"
            }
            Some(running) => return rules::wish(running, wish, call),
            None => "This server cannot fetch rules. Its messages say why, at the last start or reload.",
        };
        call.answer(&Err(format!("{why}\n")));
    }

    /// Takes over the configuration as it is now. If something is wrong with it, everything stays as it was.
    /// `who` stands in the list of the changes.
    fn reload(&mut self, who: &str) -> Result<String, String> {
        self.is_open_to_change()?;
        self.settle();
        systemd::say_reloading();
        let result = self.change(who);
        self.is_refused = result.is_err();
        numbers::note_configuration(!self.is_refused);
        match &result {
            Ok(text) => text.lines().for_each(|line| say::info!("{line}")),
            Err(text) => say::error!("{text}"),
        }
        self.notify(&format!("READY=1\nSTATUS={}", self.about()));
        // The files were read, and most of what that took is free again.
        memory::trim();
        net::forget_code();
        result
    }

    /// Puts the files of a change back and takes them over.
    fn back(&mut self, number: &str, who: &str) -> Result<String, String> {
        let number = self.changes.number_of(number)?;
        self.is_open_to_change()?;
        let (secrets, base, was_refused) = (self.live.config.secrets.clone(), self.base.clone(), self.is_refused);
        let result = self.changes.settled().back(number, who, guard::number(), (&secrets, &base), |who| self.reload(who));
        result.map_err(|failed| {
            if failed.is_undone {
                self.is_refused = was_refused;
                numbers::note_configuration(!was_refused);
                self.notify(&format!("READY=1\nSTATUS={}", self.about()));
            }
            failed.why
        })
    }

    /// Whether another configuration can be taken over now, or why not.
    fn is_open_to_change(&self) -> Result<(), String> {
        if self.ending.is_some() {
            return Err("The server ends right now, so nothing new is taken over.\n".to_owned());
        }
        if self.heir.is_some() {
            return Err("Another server starts right now, and takes over with the configuration as it is.\n".to_owned());
        }
        Ok(())
    }

    fn change(&mut self, who: &str) -> Result<String, String> {
        changes::finish(&self.place.path);
        let mut found = self.place.read();
        let Some(live) = found.prepare(false, Some(&self.live)) else {
            return Err(found.checked.report(&found.path, false));
        };
        let files = Files::of(&found, &live.config.secrets);
        let mut said = String::new();
        let (old, is_heard) = self.take_over(live, found.base, &mut said)?;
        found.checked.sources.closed().iter().for_each(|text| _ = writeln!(said, "{text}"));
        if self.is_daemon {
            let next = found.checked.messages.take().map(|path| self.base.join(path));
            if next.is_none() && self.messages.is_some() && self.original_errors.is_none() {
                let _ = writeln!(
                    said,
                    "The original error output is no longer available. Messages stay in the current log. Set error_log to a file to move them."
                );
            } else {
                self.messages = next;
                if let Err(why) = self.write_messages() {
                    let _ = writeln!(said, "{why}. The messages go on where they were");
                }
            }
        }
        self.read = Instant::now();
        self.own = found.checked.own.take();
        if let Err(why) = self.write_number() {
            let _ = writeln!(said, "{why}");
        }
        let _ = writeln!(said, "{} is in use as it is now: {}.", self.place.path.display(), self.about());
        self.compare(&old, &mut said);
        self.forget_paused(&mut said);
        if self.program.is_other() {
            let _ = writeln!(said, "{NEWER}");
        }
        if !is_heard {
            let _ = writeln!(said, "Some of the workers have not answered for a while. If that stays so, start the server again.");
        }
        self.changes.keep(files, who.to_owned());
        Ok(said)
    }

    /// Other versions of the rules are to be used.
    fn change_rules(&mut self) -> Result<(), String> {
        let text = match self.take_again() {
            Some(Ok(true)) => return Ok(()),
            Some(Ok(false)) => "Some workers have not confirmed the new rules. Check the server with: jetgate status".to_owned(),
            Some(Err(why)) => format!(
                "The server cannot change to other rules, and goes on with those it has: {}\nAfter correcting this, run: jetgate reload",
                why.trim_end()
            ),
            None => "The server is ending or changing over. Check the rules on the running server with: jetgate rules".to_owned(),
        };
        text.lines().filter(|line| !line.is_empty()).for_each(|line| say::warning!("{line}"));
        Err(text)
    }

    /// Containers have come or gone. The files count as they were when somebody last had them taken over: they may be half written now.
    fn change_containers(&mut self, sites: &str) {
        // The next server asks for the containers itself.
        if self.is_open_to_change().is_err() {
            return;
        }
        let Some(own) = &self.own else { return };
        let mut found = Found { path: self.place.path.clone(), base: self.base.clone(), checked: own.load(sites), shown: None };
        self.settle();
        let known: Vec<String> = self.live.notes().flat_map(|note| note.lines()).map(str::to_owned).collect();
        let (mut said, base) = (String::new(), found.base.clone());
        let result = match found.prepare(false, Some(&self.live)) {
            Some(live) => self.take_over(live, base, &mut said),
            None => Err(found.checked.report(&found.path, false)),
        };
        for note in found.checked.notes.iter().filter(|_| result.is_ok()) {
            _ = writeln!(said, "{}: {}", found.checked.sources.place(note.at), note.text);
        }
        let new = said.lines().filter(|line| !line.is_empty() && !known.iter().any(|known| known == line));
        new.for_each(|line| say::warning!("{line}"));
        match result {
            Ok((old, is_heard)) => {
                let mut said = String::new();
                self.compare(&old, &mut said);
                self.forget_paused(&mut said);
                said.lines().filter(|line| !line.is_empty()).for_each(|line| say::info!("{line}"));
                say::info!("{}", containers::difference(&old.config, &self.live.config));
                if !is_heard {
                    say::warning!("Some workers have not confirmed the sites of the containers. Check the server with: jetgate status");
                }
            }
            Err(why) => {
                say::error!("The sites of the containers stay as they were, because the new ones cannot be used: {}", why.trim_end());
            }
        }
        memory::trim();
        net::forget_code();
    }

    /// Has visitors and applications get what is new in the files with certificates.
    fn look_at_files(&mut self) {
        let Some(new) = self.files.look(&self.live) else { return };
        let named = |files: &[PathBuf]| files.iter().map(|path| path.display().to_string()).collect::<Vec<_>>().join(" and ");
        let result = self.take_again();
        let (bad, new): (Vec<_>, Vec<_>) = new.into_iter().partition(|path| self.live.ports.lacks_file(path));
        if !bad.is_empty() && matches!(result, Some(Ok(_))) {
            say::error!("What is new in {} cannot be used either. The reason is shown by: jetgate check", named(&bad));
        }
        let new = named(&new);
        match result {
            _ if new.is_empty() => {}
            Some(Ok(true)) => say::info!("What is new in {new} is in use."),
            Some(Ok(false)) => say::warning!("Some workers have not confirmed the change to {new}. Check the server with: jetgate status"),
            Some(Err(why)) => self.files.failed(&new, why),
            None => {}
        }
    }

    /// Takes over the same configuration again, because something that it names is new. Its text counts as it was when somebody last had it
    /// taken over: the files may be half written now. Nothing happens while this server ends or another one starts.
    fn take_again(&mut self) -> Option<Result<bool, String>> {
        if self.ending.is_some() || self.heir.is_some() {
            return None;
        }
        self.settle();
        let (path, base) = (self.place.path.display().to_string(), self.base.clone());
        let known: Vec<String> = self.live.notes().flat_map(|note| note.lines()).map(str::to_owned).collect();
        // The files may say something else by now, so the lines stay as they were read.
        let quotes = |_: &_| self.live.quotes.clone();
        let live = Live::new(self.live.config.clone(), &base, &|_| path.clone(), &quotes, Some(&self.live), false);
        let mut said = String::new();
        let result = live.and_then(|live| self.take_over(live, base, &mut said)).map(|(_, heard)| {
            self.forget_paused(&mut said);
            heard
        });
        // The log has the rest since the time before.
        let new = said.lines().filter(|line| !line.is_empty() && !known.iter().any(|known| known == line));
        new.for_each(|line| say::warning!("{line}"));
        memory::trim();
        net::forget_code();
        Some(result)
    }

    /// From now on this holds. Returns what held until now, and whether all workers have heard of it. If something cannot be opened,
    /// everything stays as it was.
    fn take_over(&mut self, mut live: Live, base: PathBuf, said: &mut String) -> Result<(Arc<Live>, bool), String> {
        mates::find(&live).map_err(|why| format!("{why}\nThe server goes on as before.\n"))?;
        let workers = self.shared.loads.len();
        let ears = self
            .doors
            .open(&mut live, &base, workers, &mut |text| _ = writeln!(said, "{text}"))
            .map_err(|why| format!("{why}\nThe server goes on as before.\n"))?;
        // Nothing can go wrong any more.
        say::as_json(live.config.messages_json);
        memory::allow(live.config.memory);
        self.doors.sweep();
        let closed = complain(self.rights.as_ref(), &live, &base);
        live.notes().chain(&closed).for_each(|note| _ = writeln!(said, "{note}"));
        live.resize_stores();
        self.closing.change(&self.live.depots, &live.depots, self.rights.as_ref());
        let live = Arc::new(live);
        self.certificates = certificates::start(live.clone(), &base, self.certificates.take());
        self.issuers = issuers::start(&live, self.issuers.take());
        self.rules = rules::start(&live, self.rules.take());
        self.containers = containers::start(&live, self.containers.take());
        self.mates = mates::start(&live, self.mates.take());
        self.files = certificates::Files::new(&live, &base);
        sticky::prepare(&live.config);
        let is_heard = self.shared.change(&live, ears);
        let old = mem::replace(&mut self.live, live);
        self.old.push(old.clone());
        (self.base, self.has_rest) = (base, true);
        Ok((old, is_heard))
    }

    /// Says what is different, as far as somebody would look for it.
    fn compare(&self, old: &Live, said: &mut String) {
        let (before, now) = (udp::addresses(old), udp::addresses(&self.live));
        for address in now.iter().filter(|address| !before.contains(address)) {
            _ = writeln!(said, "listening on udp://{address}");
        }
        for address in before.iter().filter(|address| !now.contains(address)) {
            _ = writeln!(said, "no longer listening on udp://{address}");
        }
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
                let _ = writeln!(said, "What stands behind \"{what}\" counts from the next start on: jetgate restart");
            }
        }
    }

    /// Write to the configured file, or return to the original file or terminal.
    fn write_messages(&self) -> Result<(), String> {
        if let Some(path) = &self.messages {
            let file = log::open(path, log::USUAL).map_err(|e| log::trouble(path, &e))?;
            handover::write_errors_to(&file);
        } else if let Some(file) = &self.original_errors {
            handover::write_errors_to(file);
        }
        Ok(())
    }

    /// Goes on in new files, after somebody has moved the logs away.
    fn reopen(&self) -> Result<String, String> {
        self.tell_older("reopen");
        // What has happened until now belongs into the old ones.
        self.shared.write_logs();
        // Two formats or configurations can have distinct handles for one path. Reopen each handle and count the path once.
        let (mut paths, mut handles) = (HashSet::new(), HashSet::new());
        let logs = self.old.iter().chain([&self.live]).flat_map(|live| &live.logs);
        let wrong = logs.filter_map(|log| {
            paths.insert(log.path());
            if !handles.insert(log.file().as_raw_fd()) {
                return None;
            }
            log.reopen().err()
        });
        let messages = self.write_messages().err().map(|why| format!("{why}. Until then, it goes on in the old file"));
        let wrong = wrong.chain(messages).fold(String::new(), |all, one| format!("{all}{one}.\n"));
        if !wrong.is_empty() {
            say::error!("{wrong}");
            return Err(wrong);
        }
        paths.extend(self.messages.as_deref());
        let many = paths.len();
        let mut note = format!("{} opened again.\n", if many == 1 { "1 log was".to_owned() } else { format!("{many} logs were") });
        // Older servers passed the open file alone. It may also be a redirection by the shell.
        if self.is_daemon
            && self.messages.is_none()
            && self.original_errors.is_none()
            && fs::metadata("/proc/self/fd/2").is_ok_and(|f| f.is_file())
        {
            note.push_str("Messages still go to the open file passed on at restart. To reopen it, set error_log to its path and run jetgate reload.\n");
        }
        Ok(note)
    }

    fn about(&self) -> String {
        let doors = self.live.doors.iter().flatten().count() + udp::addresses(&self.live).len();
        let addresses = if doors == 1 { "1 address".to_owned() } else { format!("{doors} addresses") };
        format!("{} on {addresses}", count(self.sites(), "site"))
    }

    /// All that has a block of its own: websites, and those whose connections are sent on.
    fn sites(&self) -> usize {
        self.live.config.sites.len() + self.live.config.streams.len()
    }

    fn status(&self) -> String {
        let mut out = format!(
            "jetgate {} runs as process {}, for {} now.\n\n",
            env!("CARGO_PKG_VERSION"),
            guard::number(),
            how_long(self.since.elapsed())
        );
        let doors: Vec<String> = self
            .live
            .doors
            .iter()
            .flatten()
            .map(|door| name(&self.live, door))
            .chain(udp::addresses(&self.live).iter().map(|address| format!("udp://{address}")))
            .collect();
        let user = self.rights.as_ref().map_or(String::new(), |rights| format!(", as the user {}", rights.name));
        let ways = if epoll::why().is_some() { "epoll" } else { "io_uring" };
        let rows = [
            ("Configuration", format!("{}, read {} ago", self.place.path.display(), how_long(self.read.elapsed()))),
            ("Sites", self.sites().to_string()),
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
        for older in &self.older {
            let visitors = older.left.map_or_else(|| "visitors".to_owned(), |left| count(left, "visitor"));
            let _ = writeln!(out, "\nProcess {}, the server before this one, still has {visitors}.", older.number);
        }
        for address in health::paused().into_keys() {
            let _ = writeln!(out, "\n{address} is paused. Send requests there again with: jetgate resume {address}");
        }
        if self.program.is_other() {
            let _ = writeln!(out, "\n{NEWER}");
        }
        if let Some(fallen) = &self.fallen {
            let _ = writeln!(out, "\n{}", fallen.trim_end());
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
            write_number(path).map_err(|e| trouble(path, &e))?;
        }
        self.pid_file = wanted;
        Ok(())
    }

    fn remove_number(&mut self) {
        let Some(path) = self.pid_file.take() else { return };
        // Another one may have started since then, or put something else there that keeps a reader waiting.
        let text = File::options().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(&path).and_then(io::read_to_string);
        if text.is_ok_and(|text| text.trim() == guard::number().to_string()) {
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

    /// Whether nothing is left to do.
    fn is_done(&self) -> bool {
        let Some(ending) = &self.ending else { return false };
        let has_time = ending.due.is_none_or(|due| due > Instant::now());
        let has_visitors = self.shared.clients() > 0;
        if ending.is_leaving {
            // The next server could still fall over, and it wants the whole cache.
            let has_sent_all = self.moving.as_ref().is_none_or(Moving::has_sent_all);
            return self.has_left() && has_sent_all && !(has_visitors && has_time);
        }
        !has_time || !has_visitors && self.older.is_empty()
    }

    /// Lets nobody in any more, and ends the server when everybody has the last answer, or after this time.
    fn end(&mut self, limit: Option<Duration>, is_soon: bool, because: &str) {
        // Otherwise the one before would go on.
        self.settle();
        let now = Instant::now();
        let due = limit.map(|limit| now + limit);
        let before = self.ending.as_mut().and_then(|ending| ending.due);
        if let Some(ending) = self.ending.as_mut().filter(|ending| !ending.is_leaving) {
            // Whoever says it twice does not want to wait.
            let due = if is_soon && ending.is_soon { Some(now) } else { due };
            ending.due = before.into_iter().chain(due).min();
            ending.is_soon |= is_soon;
            return;
        }
        self.end_heir();
        self.ending = Some(Ending { due: before.into_iter().chain(due).min(), is_soon, is_leaving: false, calls: Vec::new() });
        self.notify("STOPPING=1");
        say::info!("ending, because {because}");
        if self.heir.is_some() {
            self.doors.leave()
        } else {
            self.doors.close()
        }
        self.certificates.iter().chain(&self.issuers).chain(&self.rules).for_each(certificates::Running::stop);
        self.mates.iter().for_each(mates::Running::stop);
        if is_soon {
            self.tell_older("stop");
        }
        self.shared.end();
        let left = self.shared.clients();
        if left > 0 {
            let time = limit.map_or(String::new(), |limit| format!(", for {} at most", how_long(limit)));
            say::info!("{} may still get their answers{time}", count(left, "visitor"));
        }
    }

    fn finish(&mut self) -> ! {
        self.mates.take().into_iter().for_each(mates::Running::part);
        self.moving.take().into_iter().for_each(Moving::part);
        self.certificates.iter().for_each(|running| running.control.wait_for_records(RECORDS));
        self.shared.write_logs();
        why::close();
        self.remove_number();
        let is_closed = depot::close(&self.live);
        if self.heir.is_none() && self.is_main {
            Kept::write(self.kept.take(), &self.place.path, &self.live);
        }
        // Without it, the next start has to read more.
        is_closed(Duration::from_secs(2));
        for call in self.ending.iter_mut().flat_map(|ending| mem::take(&mut ending.calls)) {
            call.answer_at_the_end("The server has ended.\n");
        }
        if self.heir.is_some() && !self.is_followed && !guard::is_there() {
            let e = handover::become_stand_in();
            say::warning!("This process cannot stand in for the server that has taken over: {e}. That one goes on.");
        }
        #[cfg(learning)]
        {
            unsafe extern "C" {
                fn __llvm_profile_write_file() -> libc::c_int;
            }
            // SAFETY: the compiler adds it to a program that counts how often each part of it is used.
            unsafe { __llvm_profile_write_file() };
        }
        // SAFETY: nobody else has anything left to do, and what the libraries would tidy up goes back to the system by itself.
        unsafe { libc::_exit(self.status.map_or(0, answer)) }
    }
}

/// What to say if the program is not the one that runs.
const NEWER: &str = "The program was changed since then. Have the new one take over with: jetgate restart";

/// Writes the number of this process into a file. Whatever else has this name stays as it is.
fn write_number(path: &Path) -> io::Result<()> {
    let mut file = links::open_to_write(path, libc::O_WRONLY | libc::O_CREAT, 0o644)?;
    let about = file.metadata()?;
    if !about.is_file() || about.nlink() > 1 {
        return Err(io::Error::new(io::ErrorKind::AlreadyExists, "it is not a file of its own"));
    }
    file.set_len(0)?;
    writeln!(file, "{}", guard::number())
}

/// What to say about a file for the number of the process that cannot be written.
pub fn trouble(path: &std::path::Path, error: &io::Error) -> String {
    // Only a refusal of the system comes with a number.
    let cure = if error.raw_os_error().is_some() { "Start jetgate as root" } else { "Remove what is there" };
    format!("the number of the process cannot be written to {}: {error}. {cure}, or write another path behind \"pid-file\"", path.display())
}

#[test]
fn a_worker_keeps_the_result_of_the_program_it_started() {
    let mut helper = std::process::Command::new("/bin/true").spawn().unwrap();
    let id = helper.id();
    let mut info = std::mem::MaybeUninit::uninit();
    // SAFETY: waitid fills the record. Leave the child ready for either thread to collect.
    let result = unsafe { libc::waitid(libc::P_PID, id, info.as_mut_ptr(), libc::WEXITED | libc::WNOWAIT) };
    assert_eq!(result, 0, "{}", std::io::Error::last_os_error());
    assert!(handover::children().contains(&(id as i32)));
    std::thread::spawn(|| Keeper::bury_children(None)).join().unwrap();
    assert!(helper.wait().unwrap().success());
}
