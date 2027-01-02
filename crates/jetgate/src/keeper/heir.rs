//! What the keeper does when another server takes the place of this one, and what it does as that other one.
use super::{
    Ending, Keeper, SOON, Trial,
    pages::{self, Kept, Moving},
};
use crate::{
    application::health,
    certificates, containers,
    control::Call,
    depot, drive, guard,
    handover::{self, Gift, LANGUAGE, Line, Message, Older, Said},
    issuers, mates, rules, say, systemd, why,
};
use config::report::count;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    io, mem, ptr,
    time::{Duration, Instant},
};

/// How long a new server has to run before the one before it lets go of everything.
pub(super) const TRIAL: Duration = Duration::from_secs(10);
/// How long it may take until it has taken over, and after that until it is well.
const MOST: Duration = Duration::from_secs(60);
/// What the end of a process looks like that has answered with 1.
const UNKNOWN: i32 = 1 << 8;
/// A signal with this number has been heard by the server before too.
pub(super) const PASSED_ON: usize = 0x6a65_7467;

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Stage {
    /// It reads its configuration, and everybody still comes to this server.
    Starting,
    /// Everybody goes there, but this one could go on at once.
    Trying,
    /// It is well. This one only finishes what it has begun.
    Settled,
}

/// The server that takes the place of this one.
pub(super) struct Heir {
    pub line: Line,
    pub number: u32,
    pub stage: Stage,
    version: String,
    /// When the stage began.
    since: Instant,
    /// What it says before it takes over.
    said: Option<Said>,
    /// Those who want to know how it goes, and what they hear once commands find it.
    calls: Vec<Call>,
    news: String,
    /// It takes over the ports for UDP services.
    knows_udp: bool,
    /// It can keep the name of a log file when a pipe has closed.
    knows_log: bool,
    /// The logs were moved away while it started, and it may have opened the old ones.
    pub has_to_reopen: bool,
    /// How many visitors it knows to be left here.
    told: usize,
    /// How many requests it knows to be under way here: for each address that is paused, and for each address in a group.
    pub told_busy: BTreeMap<String, u32>,
}

/// Has a process hear a signal that this one has got.
pub fn pass_on(number: i32, signal: i32) {
    // SAFETY: the value is only a number for the one who gets it.
    unsafe { libc::sigqueue(number, signal, libc::sigval { sival_ptr: ptr::without_provenance_mut(PASSED_ON) }) };
}

/// Ends a process that this one has started, if it is not at its end already, and says how it has ended. None if it is not one of ours.
pub fn end_of(number: u32) -> Option<i32> {
    // Other numbers stand for whole groups of processes, or for all.
    let number = i32::try_from(number).ok().filter(|&number| number > 1)?;
    let mut status = 0;
    // SAFETY: the status has room for what the kernel writes. Nobody else can have the number while we have not asked for the end.
    unsafe {
        match libc::waitpid(number, &raw mut status, libc::WNOHANG) {
            0 => {
                libc::kill(number, libc::SIGKILL);
                (libc::waitpid(number, &raw mut status, 0) > 0).then_some(status)
            }
            1.. => Some(status),
            _ => None,
        }
    }
}

/// The same for the server that is to take over, whoever has started it.
fn end_next(number: u32, is_leaving: bool) -> Option<i32> {
    if guard::is_there() { guard::end_next(is_leaving) } else { end_of(number) }
}

/// What the next servers leave behind comes to this process.
pub fn inherit_children() {
    // SAFETY: the call takes no pointer.
    unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) };
}

fn how(status: Option<i32>) -> String {
    match status {
        None => "for an unknown reason".to_owned(),
        Some(status) if libc::WIFSIGNALED(status) => format!("by signal {}", libc::WTERMSIG(status)),
        Some(status) => format!("with the answer {}", libc::WEXITSTATUS(status)),
    }
}

/// The old one.
impl Keeper {
    /// Starts the program once more, and has it take over when it is ready. `call` hears how that went.
    pub(super) fn restart(&mut self, call: Option<Call>) {
        let answer = |call: Option<Call>, text: String| {
            say::error!("{text}");
            call.into_iter().for_each(|call| call.answer(&Err(text.clone())));
        };
        if self.ending.is_some() {
            return answer(call, "The server ends right now, so no other one is started.\n".to_owned());
        }
        if let Some(heir) = &mut self.heir {
            // Somebody else has said it already.
            return heir.calls.extend(call);
        }
        self.settle();
        if !self.is_followed && !guard::is_there() {
            inherit_children();
        }
        let next = if guard::is_there() { guard::start_next() } else { self.program.start().map_err(|e| e.to_string()) };
        match next {
            Ok((line, number, said)) => {
                self.heir = Some(Heir {
                    line,
                    number,
                    stage: Stage::Starting,
                    version: String::new(),
                    since: Instant::now(),
                    said: Some(said),
                    calls: call.into_iter().collect(),
                    news: String::new(),
                    knows_udp: false,
                    knows_log: false,
                    has_to_reopen: false,
                    told: 0,
                    told_busy: BTreeMap::new(),
                });
            }
            Err(e) => {
                let path = self.program.path.display();
                answer(call, format!("{path} cannot be started: {e}. The server goes on as before.\n"));
            }
        }
    }

    pub(super) fn heir_line(&self) -> Option<&Line> {
        self.heir.as_ref().map(|heir| &heir.line)
    }

    /// How long the new server may still take for what it does.
    pub(super) fn heir_time(&self) -> Option<Duration> {
        let heir = self.heir.as_ref().filter(|heir| heir.stage != Stage::Settled)?;
        Some(MOST.saturating_sub(heir.since.elapsed()))
    }

    /// Whether another server has taken over, and this one cannot go on any more.
    pub(super) fn has_left(&self) -> bool {
        self.heir.as_ref().is_some_and(|heir| heir.stage == Stage::Settled)
    }

    /// Hears what the new server says.
    pub(super) fn hear_heir(&mut self) {
        while let Some(heir) = &mut self.heir {
            match heir.line.hear_now() {
                Ok(Some(message)) => self.follow(message),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                _ => self.lose_heir(None),
            }
        }
        if self.heir_time().is_some_and(|time| time.is_zero()) {
            self.lose_heir(Some(format!("It has not answered for {} seconds.\n", MOST.as_secs())));
        }
        if let Some(heir) = self.heir.as_mut().filter(|heir| heir.stage == Stage::Settled) {
            let left = self.shared.clients();
            if left != heir.told && heir.line.say_now(&format!("left {left}")).is_ok() {
                heir.told = left;
            }
        }
        self.tell_busy();
    }

    fn follow(&mut self, message: Message) {
        let Some(heir) = &mut self.heir else { return };
        let (word, rest) = message.text.split_once(' ').unwrap_or((&message.text, ""));
        match (word, heir.stage) {
            ("udp", Stage::Starting) => heir.knows_udp = true,
            ("log", Stage::Starting) => heir.knows_log = true,
            ("hello", Stage::Starting) => {
                let (language, version) = rest.split_once(' ').unwrap_or_default();
                heir.version = version.to_owned();
                if language != LANGUAGE {
                    let own = env!("CARGO_PKG_VERSION");
                    let cure = "End this one with \"jetgate stop\", and start the new one.";
                    return self.lose_heir(Some(format!("jetgate {version} cannot take over from jetgate {own}. {cure}\n")));
                }
                if let Err(e) = Gift::send(
                    &heir.line,
                    self.shared,
                    &mut self.doors,
                    &self.older,
                    heir.knows_udp,
                    self.original_errors.as_ref(),
                    self.messages.as_deref().filter(|_| heir.knows_log),
                ) {
                    self.lose_heir(Some(format!("The open ports cannot be handed over: {e}.\n")));
                }
            }
            // If it is not sent what it asks for, it hears that nothing comes.
            ("pages", Stage::Starting) if rest == pages::FORMAT => {
                self.moving = message.sockets.into_iter().next().and_then(|way| Moving::begin(&self.live, way, self.shared));
            }
            ("ready", Stage::Starting) => {
                self.hand_over(&rest.split(' ').collect::<Vec<_>>());
            }
            ("well", Stage::Trying) => self.let_go(),
            // It hears commands from now on, or another one has taken over from it.
            ("now", _) => {
                heir.number = rest.parse().unwrap_or(heir.number);
                // Another one may listen now, so all of it is said once more.
                heir.told_busy.values_mut().for_each(|told| *told = u32::MAX);
                let (calls, news) = (mem::take(&mut heir.calls), heir.news.clone());
                // Whoever has waited for the restart, and asks the new server next, finds these requests counted there.
                self.tell_busy();
                calls.into_iter().for_each(|call| call.answer(&Ok(news.clone())));
                // The one that was next until now may have ended before this came.
                self.bury();
                self.heir.iter().for_each(|heir| guard::follow(heir.number));
            }
            ("reopen", _) => _ = self.reopen(),
            ("pause" | "resume", _) => self.follow_pause(rest, word == "pause"),
            ("end", _) => {
                health::end(rest);
                self.shared.wake();
            }
            ("stop", _) => self.end(Some(SOON), true, "the server after it ends too"),
            _ => {}
        }
    }

    /// From now on, everybody goes to the new server. It says which doors it looks after for datagrams too, by their numbers, which ports
    /// it has for UDP services, and whether it knows `locks`.
    fn hand_over(&mut self, words: &[&str]) {
        let Some(heir) = &mut self.heir else { return };
        (heir.stage, heir.since) = (Stage::Trying, Instant::now());
        self.doors.close_ports(&self.live, |address| words.contains(&&*format!("udp://{address}")));
        let taken: Vec<_> = words.iter().filter_map(|number| number.parse().ok()).collect();
        self.shared.leave(self.doors.ways(&taken, self.shared.loads.len()));
        let due = self.live.config.finish.map(|limit| Instant::now() + limit);
        self.ending = Some(Ending { due, is_soon: false, is_leaving: true, calls: Vec::new() });
        self.certificates.iter().chain(&self.issuers).chain(&self.rules).for_each(certificates::Running::stop);
        self.containers.iter().for_each(containers::Running::stop);
        // The next one can only hear the others of a cluster when their port is free.
        self.mates.iter().for_each(mates::Running::stop);
        // Commands and scripts find the new one from now on.
        (self.control, self.pid_file) = (None, None);
        guard::close_control();
        // Whoever works on a file of a drive finds it locked there as well, with the first request.
        if words.contains(&"locks") {
            drive::tell_locks(|text| heir.line.say(text).is_ok());
        }
        // If it has gone in the meantime, this one hears that next, and goes on.
        let _ = heir.line.say("go");
        if heir.has_to_reopen {
            let _ = heir.line.say("reopen");
        }
        // It has read about these when it started, and since then there may have been others.
        let _ = heir.line.say(&format!("paused\n{}", health::list()));
        let mut text = heir.said.take().map_or(String::new(), Said::read);
        text += &format!("jetgate {} has taken over as process {}.\n", heir.version, heir.number);
        text.lines().for_each(|line| say::info!("{line}"));
        let left = self.shared.clients();
        if left > 0 {
            text += &format!("{} may still get their answers from the one before.\n", count(left, "visitor"));
        }
        heir.news = text;
    }

    /// The new server has shown that it is well, so this one keeps nothing that it does not need.
    fn let_go(&mut self) {
        let Some(heir) = &mut self.heir else { return };
        (heir.stage, heir.since) = (Stage::Settled, Instant::now());
        let number = heir.number;
        self.moving.iter().for_each(Moving::settle);
        self.doors.leave();
        self.older.clear();
        self.notify(&format!("MAINPID={number}"));
        (self.is_main, self.pulse) = (false, None);
        let _ = self.heir_line().map(|line| line.say("main"));
        // From here on there is no way back, and the new one waits for the store.
        why::close();
    }

    /// The new server is gone, or has to go. `why` says it if it cannot say so by itself.
    fn lose_heir(&mut self, why: Option<String>) {
        let Some(mut heir) = self.heir.take() else { return };
        let moving = self.moving.take();
        moving.iter().for_each(Moving::stop);
        if heir.stage == Stage::Settled {
            if systemd::is_there() {
                // systemd looks at the new one, but does not hear that it is gone while its parent, this one, is there. Until then nobody
                // answers. How it has ended is not asked for here: only then systemd sees a failure, and starts the service again.
                say::error!("ending at once, because the server after it has ended, so that systemd can start the service again");
                self.status = Some(UNKNOWN);
                self.finish();
            }
            // Whoever watches over the servers should see how the last one has ended.
            self.status = end_next(heir.number, why.is_none()).or(Some(UNKNOWN));
            return self.end(Some(SOON), true, "the server after it has ended");
        }
        let how = how(end_next(heir.number, why.is_none()));
        if heir.stage == Stage::Starting {
            let mut text = heir.said.take().map_or(String::new(), Said::read);
            if text.is_empty() && why.is_none() {
                text = format!("The new server has ended {how}, without a word.\n");
            }
            text = text + &why.unwrap_or_default() + "The new server has not started, and the one before goes on.\n";
            say::error!("{text}");
            depot::go_on(&self.live, false);
            return heir.calls.drain(..).for_each(|call| call.answer(&Err(text.clone())));
        }
        let time = heir.since.elapsed().as_secs();
        if self.ending.as_ref().is_some_and(|ending| !ending.is_leaving) {
            return;
        }
        self.ending = None;
        // This one has the pages from before, also those that visitors of the other one have taken out.
        if moving.is_some_and(|moving| moving.has_heard()) {
            self.live.stores.iter().for_each(|store| _ = store.purge_all());
        }
        depot::go_on(&self.live, true);
        if let Err(why) = self.doors.open_ports(&self.live, self.shared.loads.len()) {
            say::error!("{why}");
        }
        self.shared.come_back(self.doors.ears(self.shared.loads.len()));
        self.certificates = certificates::start(self.live.clone(), &self.base, self.certificates.take());
        self.issuers = issuers::start(&self.live, self.issuers.take());
        self.rules = rules::start(&self.live, self.rules.take());
        self.containers = containers::start(&self.live, self.containers.take());
        self.mates = mates::start(&self.live, self.mates.take());
        self.control = super::open_control().ok().flatten();
        let trouble = self.write_number().err().map_or(String::new(), |why| why + "\n");
        let why = why.unwrap_or_else(|| format!("It has ended {how}, after {}.\n", count(time as usize, "second")));
        let text = format!("The new server has fallen over, and the one before goes on. {why}");
        say::error!("{text}{trouble}");
        heir.calls.drain(..).for_each(|call| call.answer(&Err(text.clone())));
        self.fallen = Some(text);
    }

    /// The new server hears it too, or it is not wanted any more.
    pub(super) fn end_heir(&mut self) {
        if let Some(heir) = self.heir.take_if(|heir| heir.stage == Stage::Starting) {
            self.moving.take().iter().for_each(Moving::stop);
            end_next(heir.number, false);
            let text = "The server ends right now, so no other one is started.\n".to_owned();
            heir.calls.into_iter().for_each(|call| call.answer(&Err(text.clone())));
        }
    }
}

/// The new one.
impl Keeper {
    /// Tells the server before this one that all is well. It lets go then, and cannot go on any more.
    pub(super) fn settle(&mut self) {
        let Some(Trial { from, .. }) = self.trial.take() else { return };
        self.doors.sweep();
        if let Some(older) = self.older.iter_mut().find(|older| older.number == from)
            && older.line.say("well").is_ok()
        {
            // Whoever watches over the servers hears this one only after that.
            while let Ok(Some(message)) = older.line.hear() {
                if message.text == "main" {
                    break;
                }
                note(older, &message.text);
            }
        }
        self.is_main = true;
        self.kept = Kept::begin(&self.place.path, &self.live, false);
        self.pulse = systemd::pulse();
        self.notify(&format!("READY=1\nSTATUS={}", self.about()));
    }

    /// Says that all is well, once it has gone well for long enough.
    pub(super) fn look_at_trial(&mut self) {
        let is_over = self.trial.as_ref().is_some_and(|trial| trial.until <= Instant::now());
        if is_over && self.shared.tell_all(|_| Box::new(|| {})) {
            self.settle();
        }
    }

    /// Hears how the servers before this one get on.
    pub(super) fn hear_older(&mut self) {
        let mut gone = Vec::new();
        for older in &mut self.older {
            loop {
                match older.line.hear_now() {
                    Ok(Some(message)) => note(older, &message.text),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    _ => {
                        gone.push((older.number, older.generation));
                        break;
                    }
                }
            }
        }
        for (number, generation) in gone {
            self.older.retain(|older| older.number != number);
            self.doors.forget(generation);
            self.shared.forget(generation);
            if self.trial.as_ref().is_some_and(|trial| trial.from == number) {
                self.settle();
            }
        }
    }

    pub(super) fn tell_older(&self, what: &str) {
        self.older.iter().for_each(|older| _ = older.line.say_now(what));
    }
}

/// What a server before this one says. An address may have spaces in it, if it is a path.
fn note(older: &mut Older, text: &str) {
    if let Some(list) = text.strip_prefix("paused\n") {
        return health::take_list(list);
    }
    let (word, rest) = text.split_once(' ').unwrap_or((text, ""));
    match (word, rest.rsplit_once(' ')) {
        ("left", _) => older.left = rest.parse().ok().or(older.left),
        ("busy", Some((address, busy))) => _ = busy.parse().map(|busy| older.busy.insert(address.to_owned(), busy)),
        _ => {}
    }
}

/// Stands where the first server stood, for whoever has started it: signals get to the server that runs now, and it ends when the last
/// one has ended, in the same way.
pub(super) fn stand_in(signals: &super::Signals, mut unheard: VecDeque<super::Heard>, mut heirs: Vec<i32>) -> i32 {
    inherit_children();
    let mut last = 0;
    let mut stopping = None;
    let mut told = BTreeSet::new();
    loop {
        loop {
            let mut status = 0;
            // SAFETY: the status has room for what the kernel writes.
            match unsafe { libc::waitpid(-1, &raw mut status, libc::WNOHANG) } {
                0 => break,
                pid @ 1.. => {
                    last = status;
                    told.remove(&pid);
                    heirs.retain(|&heir| heir != pid);
                }
                _ => return last,
            }
        }
        // Without /proc, only those are found that were known before. A number that is no child may be anybody by now.
        let here = || {
            let known = heirs.iter().copied().filter(|&heir| guard::state(heir).is_some());
            handover::children().into_iter().chain(known).collect::<BTreeSet<_>>()
        };
        // A child already exiting may never read the stop signal. Once it has
        // exited, its children belong to us. Tell each new arrival once.
        if let Some(signal) = stopping {
            for child in here() {
                if told.insert(child) {
                    pass_on(child, signal);
                }
            }
        }
        if unheard.is_empty() {
            signals.wait();
        }
        while let Some(heard) = unheard.pop_front().or_else(|| signals.next()) {
            if heard.signal == libc::SIGCHLD || heard.is_for_all {
                continue;
            }
            if matches!(heard.signal, libc::SIGTERM | libc::SIGINT | libc::SIGQUIT) {
                stopping = Some(heard.signal);
                told.clear();
            } else {
                here().into_iter().for_each(|child| pass_on(child, heard.signal));
            }
        }
    }
}
