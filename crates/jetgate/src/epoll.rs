//! Does what a worker asks for where io_uring is missing, too old or forbidden. Every operation is tried at once, and again
//! when epoll says that it can go on. The results look like those of io_uring, so nothing else has to know.
use crate::{
    buffers::{Buffers, Kind},
    datagram, net,
    runtime::{self, Ask},
    say, slab,
};
use config::quick::Quick;
use io_uring::{IoUring, Probe, opcode};
use std::{
    collections::BTreeSet,
    env,
    io::{self, ErrorKind},
    mem,
    ops::Range,
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    ptr,
    sync::{Mutex, MutexGuard, OnceLock, PoisonError, RwLock},
};

// The flags of a result, as io_uring has them. The number of the buffer is in the upper half.
const BUFFER: u32 = 1;
const MORE: u32 = 2;
const NOT_EMPTY: u32 = 4;

/// The result of what cannot be done yet.
const LATER: i32 = -libc::EAGAIN;
/// So many results of one operation come in a turn, so that a busy socket does not hold up the others.
const AT_ONCE: usize = 8;
/// While there is other work, epoll is only asked after so many turns.
const TURNS: u32 = 4;
/// How many descriptors epoll names at once. Whoever has waited longest comes first among these, so with thousands of connections all that
/// have something to say should be there.
const NAMED: usize = 4096;
/// With more named at once than this, not all of them can be read before the first ones have their answers. A worker has 1,024 short
/// buffers.
const CROWD: usize = 768;
/// So many at first. A list that is full gets twice as long, and the rest comes into it at once.
const NAMED_FIRST: usize = 32;
/// With so many of them the worker goes on before it looks at the next ones. All at once would hold a buffer for each.
const TOGETHER: usize = 16;
/// So many jobs may wait until nothing more has come. Sending answers in a row wakes the clients less often.
const JOBS: usize = 128;
const IN: u32 = libc::EPOLLIN as u32;
const OUT: u32 = libc::EPOLLOUT as u32;
/// Epoll says these without being asked. Whatever waits learns what has happened when it is tried again.
const BROKEN: u32 = (libc::EPOLLERR | libc::EPOLLHUP) as u32;
/// Stands for the mailbox, where the number of a descriptor would be.
const MAIL: u64 = u64::MAX;
/// The same for a descriptor that was closed after epoll had named it.
const GONE: u64 = u64::MAX - 1;
const MILLISECOND: u64 = 1_000_000;
const NOTHING: libc::epoll_event = libc::epoll_event { events: 0, u64: 0 };

/// The tag of an operation, its result, and flags.
pub type Done = (u64, i32, u32);

/// What a worker wants done.
pub enum Job {
    Start(u64, Ask),
    Cancel(u64),
    Close(RawFd),
    /// Something was sent to it without asking here.
    Sent(RawFd),
    /// Calls with this tag after so many milliseconds.
    Call(u64, u64),
    /// Gives another worker a result with the first tag. If that fails, the second one comes back.
    Tell(RawFd, u64, u64),
}

/// Where other workers leave what they tell this one.
struct Mailbox {
    letters: Mutex<Vec<u64>>,
    bell: OwnedFd,
}

/// The number of a worker is its place in here.
static MAILBOXES: RwLock<Vec<&'static Mailbox>> = RwLock::new(Vec::new());

/// An operation that is not finished.
struct Work {
    ask: Ask,
    /// How much was sent, or whether a connection is on its way.
    progress: usize,
    /// When to go on, if it does not wait for a descriptor.
    due: Option<u64>,
}

/// The operations that wait for one descriptor. There are hardly ever more than two, and those take no memory of their own.
struct Waiting {
    first: [u32; 2],
    more: Vec<u32>,
}

impl Waiting {
    const NONE: u32 = u32::MAX;

    fn push(&mut self, tag: u64) {
        match self.first.iter_mut().find(|place| **place == Self::NONE) {
            Some(place) => *place = tag as u32,
            None => self.more.push(tag as u32),
        }
    }

    fn retain(&mut self, mut stays: impl FnMut(u64) -> bool) {
        self.first.iter_mut().filter(|place| **place != Self::NONE).for_each(|place| {
            if !stays((*place).into()) {
                *place = Self::NONE;
            }
        });
        self.more.retain(|&tag| stays(tag.into()));
    }

    fn is_empty(&self) -> bool {
        self.first == [Self::NONE; 2] && self.more.is_empty()
    }
}

impl Default for Waiting {
    fn default() -> Self {
        Self { first: [Self::NONE; 2], more: Vec::new() }
    }
}

#[derive(Default)]
struct Watch {
    /// What epoll looks for. With nothing, it does not know the descriptor.
    events: u32,
    waiting: Waiting,
    /// When something was sent to it last, counted in sends.
    sent: u64,
    /// Where epoll has named it, if it did.
    place: u16,
    /// Whether it leads to an application.
    is_made: bool,
}

pub struct Epoll {
    epoll: OwnedFd,
    mailbox: &'static Mailbox,
    number: RawFd,
    /// By the numbers of the operations.
    works: Vec<Option<Work>>,
    /// Those of the descriptors that this worker has to do with. They have their numbers for the whole process, so a list with a place for
    /// each number would be as long as all workers together have connections.
    watches: Quick<RawFd, Watch>,
    /// When to call, in nanoseconds, and with which tag.
    calls: BTreeSet<(u64, u64)>,
    events: Vec<libc::epoll_event>,
    /// Their places in there with what decides whose turn it is, and those of them that nobody has looked at yet.
    order: Vec<u64>,
    named: Range<usize>,
    /// Whether there are more than `CROWD`.
    is_crowded: bool,
    sends: u64,
    /// Turns since epoll was asked.
    turns: u32,
}

/// Whether the workers have to do without io_uring. All of them do the same, or they could not tell each other anything.
pub fn is_needed() -> bool {
    static NEEDED: OnceLock<bool> = OnceLock::new();
    *NEEDED.get_or_init(|| {
        let reason = why();
        reason.iter().for_each(|reason| say::warning!("using epoll instead of io_uring: {reason}"));
        reason.is_some()
    })
}

/// Why there can be no io_uring, if that is so.
pub fn why() -> Option<String> {
    if env::var_os("JETGATE_WITHOUT_IO_URING").is_some_and(|value| value == "1") {
        return Some("JETGATE_WITHOUT_IO_URING is set".to_owned());
    }
    runtime::ring().and_then(try_ring).err().map(|e| e.to_string())
}

/// Finds out whether there is a ring that can do all that is needed.
fn try_ring(ring: IoUring) -> io::Result<()> {
    let mut probe = Probe::new();
    ring.submitter().register_probe(&mut probe)?;
    let is_complete = [
        opcode::AcceptMulti::CODE,
        opcode::RecvMulti::CODE,
        opcode::Send::CODE,
        opcode::RecvMsgMulti::CODE,
        opcode::SendMsg::CODE,
        opcode::Connect::CODE,
        opcode::Read::CODE,
        opcode::PollAdd::CODE,
        opcode::Timeout::CODE,
        opcode::AsyncCancel::CODE,
        opcode::Close::CODE,
        opcode::MsgRingData::CODE,
    ]
    .iter()
    .all(|&code| probe.is_supported(code));
    if !is_complete {
        return Err(io::Error::new(ErrorKind::Unsupported, "the kernel does not have all of it"));
    }
    Buffers::check(ring).map_err(|e| io::Error::new(e.kind(), format!("cannot register the receive buffers: {e}")))
}

/// What a system call has returned, as io_uring says it.
fn outcome(result: isize) -> i32 {
    if result < 0 { -io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO) } else { result as i32 }
}

fn owned(descriptor: i32) -> io::Result<OwnedFd> {
    if descriptor < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: it was just made, and nobody else has it.
    Ok(unsafe { OwnedFd::from_raw_fd(descriptor) })
}

fn now() -> u64 {
    let time = runtime::clock(libc::CLOCK_MONOTONIC);
    time.tv_sec as u64 * 1000 * MILLISECOND + time.tv_nsec as u64
}

impl Mailbox {
    fn letters(&self) -> MutexGuard<'_, Vec<u64>> {
        self.letters.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn put(&self, letter: u64) {
        let mut letters = self.letters();
        letters.push(letter);
        // Those after the first are found together with it.
        if letters.len() == 1 {
            let one = 1_u64;
            // SAFETY: these are eight bytes.
            unsafe { libc::write(self.bell.as_raw_fd(), (&raw const one).cast(), 8) };
        }
    }
}

impl Work {
    /// The descriptor it waits for, and what has to happen there.
    fn wanted(&self) -> (RawFd, u32) {
        match self.ask {
            // Of the workers that share a local listener, only one has to wake up.
            Ask::Accept(listener) => (listener, IN | libc::EPOLLEXCLUSIVE as u32),
            Ask::Receive { from, .. } | Ask::Datagrams(from, _) => (from, IN),
            Ask::Send { to, .. } | Ask::Message(to, _) => (to, OUT),
            Ask::Connect { socket, .. } => (socket, OUT),
            Ask::Ready { descriptor, events } => (descriptor, events as u32),
            Ask::Read { .. } | Ask::Write { .. } | Ask::Pass(_) => (-1, 0),
        }
    }

    /// Whether others have the descriptor too, and may close it without a word: the sockets of a door belong to all of a server.
    fn is_shared(&self) -> bool {
        matches!(self.ask, Ask::Accept(_) | Ask::Datagrams(..) | Ask::Message(..))
    }

    /// Goes on with it. Returns its last result, or nothing if it has to wait. `fired` is what epoll has said.
    fn go_on(&mut self, tag: u64, fired: u32, buffers: &mut Buffers, done: &mut Vec<Done>) -> Option<(i32, u32)> {
        match self.ask {
            Ask::Accept(listener) => {
                for _ in 0..AT_ONCE {
                    let flags = libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
                    // SAFETY: without room for it, the address is not written.
                    match outcome(unsafe { libc::accept4(listener, ptr::null_mut(), ptr::null_mut(), flags) } as isize) {
                        LATER => return None,
                        client @ 0.. => done.push((tag, client, MORE)),
                        error => return Some((error, 0)),
                    }
                }
                None
            }
            Ask::Receive { from, kind, always, .. } => {
                for _ in 0..AT_ONCE {
                    let Some((id, start, room)) = buffers.next(kind) else {
                        return net::more_has_come(from).then_some((-libc::ENOBUFS, 0));
                    };
                    // SAFETY: the buffer is free and has this much room.
                    let result = match outcome(unsafe { net::take(from, start, room, 0) }) {
                        LATER => return None,
                        came @ 1.. => came,
                        last => return Some((last, 0)),
                    };
                    buffers.take(id, result as usize);
                    let is_full = result as usize == room;
                    let flags = BUFFER | u32::from(id) << 16 | if is_full { NOT_EMPTY } else { 0 };
                    if !always {
                        return Some((result, flags));
                    }
                    done.push((tag, result, flags | MORE));
                    // Trying again would find nothing. Whatever comes now, epoll says it.
                    if !is_full {
                        break;
                    }
                }
                None
            }
            Ask::Datagrams(from, _) => {
                for _ in 0..AT_ONCE {
                    let Some((id, start, room)) = buffers.next(Kind::Wide) else { return Some((-libc::ENOBUFS, 0)) };
                    // SAFETY: the buffer is free and has this much room.
                    let result = match outcome(unsafe { datagram::receive(from, start, room) }) {
                        LATER => return None,
                        came @ 0.. => came,
                        error => return Some((error, 0)),
                    };
                    buffers.take(id, result as usize);
                    done.push((tag, result, BUFFER | u32::from(id) << 16 | MORE));
                }
                None
            }
            Ask::Message(to, message) => {
                // SAFETY: the message is kept until the operation is finished.
                match outcome(unsafe { libc::sendmsg(to, message, libc::MSG_NOSIGNAL) }) {
                    LATER => None,
                    result => Some((result, 0)),
                }
            }
            Ask::Send { to, bytes, length, more } => {
                let flags = libc::MSG_NOSIGNAL | if more { libc::MSG_MORE } else { 0 };
                // SAFETY: the bytes are kept until the operation is finished, and so many of them are left.
                match outcome(unsafe { net::give(to, bytes.add(self.progress), length - self.progress, flags) }) {
                    LATER => None,
                    sent @ 0.. => {
                        self.progress += sent as usize;
                        (self.progress >= length).then_some((length as i32, 0))
                    }
                    error => Some((if self.progress > 0 { self.progress as i32 } else { error }, 0)),
                }
            }
            Ask::Connect { socket, .. } if self.progress > 0 => {
                let (mut error, mut size) = (0, size_of::<i32>() as u32);
                // SAFETY: there is room for the answer.
                let result = unsafe { libc::getsockopt(socket, libc::SOL_SOCKET, libc::SO_ERROR, (&raw mut error).cast(), &raw mut size) };
                Some((if result < 0 { outcome(-1) } else { -error }, 0))
            }
            Ask::Connect { socket, address, length } => {
                // SAFETY: the address is kept until the operation is finished.
                let result = outcome(unsafe { libc::connect(socket, address, length) } as isize);
                if result == -libc::EINPROGRESS {
                    self.progress = 1;
                } else if result == LATER {
                    // The queue of a local socket is full, and nothing says when it has room again.
                    self.due = Some(now() + 2 * MILLISECOND);
                } else {
                    return Some((result, 0));
                }
                None
            }
            Ask::Read { file, at, room, length } => {
                // SAFETY: the memory is kept until the operation is finished, and is as large as this.
                Some((outcome(unsafe { libc::pread(file, room.cast(), length, at as i64) }), 0))
            }
            Ask::Write { file, at, bytes, length } => {
                // SAFETY: the bytes are kept until the operation is finished.
                Some((outcome(unsafe { libc::pwrite(file, bytes.cast(), length, at as i64) }), 0))
            }
            Ask::Ready { events, .. } => Some(((fired & (events as u32 | BROKEN)) as i32, 0)),
            Ask::Pass(time) => {
                // SAFETY: the time is kept until the operation is finished. It is seconds and nanoseconds, like this one.
                let time = unsafe { time.cast::<libc::timespec>().read() };
                self.due = Some(now() + time.tv_sec as u64 * 1000 * MILLISECOND + time.tv_nsec as u64);
                None
            }
        }
    }
}

impl Epoll {
    pub fn new() -> io::Result<Self> {
        // SAFETY: these only make new descriptors.
        let epoll = owned(unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) })?;
        // SAFETY: as above.
        let bell = owned(unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) })?;
        // Each ring counts as something new, so nobody has to read the number of rings.
        let mut event = libc::epoll_event { events: IN | libc::EPOLLET as u32, u64: MAIL };
        // SAFETY: the event is only read.
        if unsafe { libc::epoll_ctl(epoll.as_raw_fd(), libc::EPOLL_CTL_ADD, bell.as_raw_fd(), &raw mut event) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // Used until the process ends.
        let mailbox: &Mailbox = Box::leak(Box::new(Mailbox { letters: Mutex::default(), bell }));
        let mut mailboxes = MAILBOXES.write().unwrap_or_else(PoisonError::into_inner);
        mailboxes.push(mailbox);
        Ok(Self {
            epoll,
            mailbox,
            number: mailboxes.len() as RawFd - 1,
            works: Vec::new(),
            watches: Quick::default(),
            calls: BTreeSet::new(),
            events: vec![NOTHING; NAMED_FIRST],
            order: Vec::new(),
            named: 0..0,
            is_crowded: false,
            sends: 0,
            turns: 0,
        })
    }

    /// The number under which other workers can tell this one something.
    pub fn number(&self) -> RawFd {
        self.number
    }

    /// Does these jobs.
    pub fn work(&mut self, jobs: &mut Vec<Job>, buffers: &mut Buffers, done: &mut Vec<Done>) {
        jobs.drain(..).for_each(|job| self.begin(job, buffers, done));
    }

    /// Whether these jobs should not wait for the ones that come next: an application can work on a request while others are read.
    pub fn is_urgent(&self, jobs: &[Job]) -> bool {
        let is_made = |to: RawFd| self.watches.get(&to).is_some_and(|watch| watch.is_made);
        jobs.len() >= JOBS || jobs.iter().any(|job| matches!(job, Job::Start(_, Ask::Send { to, .. }) if is_made(*to)))
    }

    /// Asks epoll where something has happened. If the worker `is_idle`, waits until it does. If it `is_late`, asks in any case.
    pub fn look(&mut self, is_idle: bool, is_late: bool) -> io::Result<()> {
        self.turns += 1;
        if !is_idle && !is_late && self.turns < TURNS {
            return Ok(());
        }
        self.turns = 0;
        let time = match self.calls.first() {
            _ if !is_idle => 0,
            Some((due, _)) => due.saturating_sub(now()).div_ceil(MILLISECOND).min(i32::MAX as u64) as i32,
            None => -1,
        };
        let named = net::events(self.epoll.as_raw_fd(), &mut self.events, time);
        if named < 0 {
            let error = io::Error::last_os_error();
            return if error.kind() == ErrorKind::Interrupted { Ok(()) } else { Err(error) };
        }
        let mut named = named as usize;
        while named == self.events.len() && named < NAMED {
            self.events.resize(named * 2, NOTHING);
            named += net::events(self.epoll.as_raw_fd(), &mut self.events[named..], 0).max(0) as usize;
        }
        // Epoll names a descriptor at its old place as long as something comes from it, so some would wait much longer than others. First
        // comes whoever has waited longest since something was sent to it. In a crowd the applications come before all others.
        self.is_crowded = named > CROWD;
        self.order.clear();
        for place in 0..named {
            let name = self.events[place].u64;
            let sent = self.watches.get_mut(&(name as RawFd)).map_or(0, |watch| {
                // While the list grows, epoll names some of them again. Each has one place, so that `leave` finds it.
                let before = mem::replace(&mut watch.place, place as u16) as usize;
                if before < place && self.events[before].u64 == name {
                    self.events[before].u64 = GONE;
                }
                if watch.is_made && self.is_crowded { 0 } else { watch.sent.max(1) }
            });
            self.order.push(sent * NAMED as u64 + place as u64);
        }
        self.order.sort_unstable();
        self.named = 0..named;
        Ok(())
    }

    /// Gives back the room for the names once the worker has dealt with all of them.
    pub fn rest(&mut self) {
        if self.named.is_empty() {
            self.events = vec![NOTHING; NAMED_FIRST];
            self.order = Vec::new();
        }
    }

    /// How many descriptors epoll has named that nobody has looked at yet.
    pub fn waiting(&self) -> usize {
        self.named.len()
    }

    /// Goes on with what waits for the next few descriptors that epoll has named. Returns whether there are more of them. In a crowd,
    /// each that is no application takes one place of the `room`. When there is none left, they wait until epoll names them again.
    pub fn hear(&mut self, room: &mut usize, buffers: &mut Buffers, done: &mut Vec<Done>) -> bool {
        for turn in self.named.start..self.named.end.min(self.named.start + TOGETHER) {
            let turn = self.order[turn];
            let event = self.events[turn as usize % NAMED];
            if self.is_crowded && turn >= NAMED as u64 && event.u64 != GONE {
                let Some(left) = room.checked_sub(1) else { return false };
                *room = left;
            }
            self.named.start += 1;
            match event.u64 {
                MAIL => {
                    let letters = mem::take(&mut *self.mailbox.letters());
                    done.extend(letters.into_iter().map(|tag| (tag, 0, 0)));
                }
                GONE => {}
                descriptor => self.fire(descriptor as RawFd, event.events, buffers, done),
            }
        }
        !self.named.is_empty()
    }

    /// Goes on with what waits for a time that has come.
    pub fn call(&mut self, buffers: &mut Buffers, done: &mut Vec<Done>) {
        while let Some(&(due, tag)) = self.calls.first()
            && due <= now()
        {
            self.calls.pop_first();
            match self.works.get_mut(tag as usize) {
                Some(Some(work)) if !matches!(work.ask, Ask::Pass(_)) => {
                    work.due = None;
                    self.go_on(tag, buffers, done);
                }
                work => {
                    work.into_iter().for_each(|work| *work = None);
                    done.push((tag, -libc::ETIME, 0));
                }
            }
        }
    }

    fn begin(&mut self, job: Job, buffers: &mut Buffers, done: &mut Vec<Done>) {
        match job {
            Job::Start(tag, ask) => {
                // Nothing can be there yet, or it has just been tried in vain.
                let waits_first = matches!(ask, Ask::Receive { later: true, .. } | Ask::Ready { .. });
                let number = tag as usize;
                while self.works.len() <= number {
                    slab::grow(&mut self.works);
                    self.works.push(None);
                }
                match ask {
                    Ask::Send { to, .. } => self.note_sent(to),
                    Ask::Connect { socket, .. } => self.watch(socket).is_made = true,
                    _ => {}
                }
                self.works[number] = Some(Work { ask, progress: 0, due: None });
                if waits_first { self.wait(tag, done) } else { self.go_on(tag, buffers, done) }
            }
            Job::Cancel(tag) => {
                // It may be finished already.
                let Some(work) = self.works.get_mut(tag as usize).and_then(Option::take) else { return };
                if let Some(due) = work.due {
                    self.calls.remove(&(due, tag));
                } else if let Some(watch) = self.watches.get_mut(&work.wanted().0) {
                    watch.waiting.retain(|other| other != tag);
                    if work.is_shared() {
                        self.leave(work.wanted().0);
                    }
                }
                done.push((tag, -libc::ECANCELED, 0));
            }
            Job::Close(descriptor) => {
                // The next descriptor may get the same number, and must not inherit anything.
                if let Some(watch) = self.watches.get_mut(&descriptor) {
                    watch.waiting.retain(|tag| {
                        self.works[tag as usize] = None;
                        done.push((tag, -libc::ECANCELED, 0));
                        false
                    });
                }
                // Closing it is not enough: a program that is being started has it too for a moment, and so long epoll would go on.
                self.leave(descriptor);
                // SAFETY: whoever asked for this has given it up.
                unsafe { libc::close(descriptor) };
            }
            Job::Sent(to) => self.note_sent(to),
            Job::Call(tag, time) => _ = self.call_at(now() + time * MILLISECOND, tag),
            Job::Tell(worker, heard, unheard) => {
                let mailbox = MAILBOXES.read().unwrap_or_else(PoisonError::into_inner).get(worker as usize).copied();
                match mailbox {
                    Some(mailbox) => mailbox.put(heard),
                    None => done.push((unheard, -libc::EBADF, 0)),
                }
            }
        }
    }

    fn note_sent(&mut self, to: RawFd) {
        self.sends += 1;
        self.watch(to).sent = self.sends;
    }

    /// Has this tag called at this time or right after it. Returns when, which no other call has.
    fn call_at(&mut self, mut due: u64, tag: u64) -> u64 {
        while !self.calls.insert((due, tag)) {
            due += 1;
        }
        due
    }

    fn go_on(&mut self, tag: u64, buffers: &mut Buffers, done: &mut Vec<Done>) {
        let Some(work) = &mut self.works[tag as usize] else { return };
        let Some((result, flags)) = work.go_on(tag, 0, buffers, done) else { return self.wait(tag, done) };
        let shared = work.is_shared().then(|| work.wanted().0);
        self.finish(tag, result, flags, done);
        shared.into_iter().for_each(|descriptor| self.leave(descriptor));
    }

    fn finish(&mut self, tag: u64, result: i32, flags: u32, done: &mut Vec<Done>) {
        self.works[tag as usize] = None;
        done.push((tag, result, flags));
    }

    /// Has an operation called when it can go on.
    fn wait(&mut self, tag: u64, done: &mut Vec<Done>) {
        let Some(work) = &self.works[tag as usize] else { return };
        let (descriptor, events) = work.wanted();
        if let Some(due) = work.due {
            let due = self.call_at(due, tag);
            self.works[tag as usize].iter_mut().for_each(|work| work.due = Some(due));
            return;
        }
        let watched = self.watch(descriptor).events;
        let all = watched | events;
        if all != watched
            && let Err(e) = self.look_for(descriptor, all)
        {
            return self.finish(tag, -e.raw_os_error().unwrap_or(libc::EIO), 0, done);
        }
        self.watch(descriptor).waiting.push(tag);
    }

    fn watch(&mut self, descriptor: RawFd) -> &mut Watch {
        self.watches.entry(descriptor).or_default()
    }

    /// Has epoll look for these from now on, or forget the descriptor if there are none.
    fn look_for(&mut self, descriptor: RawFd, events: u32) -> io::Result<()> {
        let watch = self.watches.entry(descriptor).or_default();
        let how = match (watch.events, events) {
            (0, 0) => return Ok(()),
            (0, _) => libc::EPOLL_CTL_ADD,
            (_, 0) => libc::EPOLL_CTL_DEL,
            _ => libc::EPOLL_CTL_MOD,
        };
        let mut event = libc::epoll_event { events, u64: descriptor as u64 };
        // SAFETY: the event is only read.
        if unsafe { libc::epoll_ctl(self.epoll.as_raw_fd(), how, descriptor, &raw mut event) } < 0 {
            return Err(io::Error::last_os_error());
        }
        watch.events = events;
        Ok(())
    }

    /// Has epoll forget a descriptor when nobody waits for it. Once it is closed, the next one with this number must not inherit
    /// anything.
    fn leave(&mut self, descriptor: RawFd) {
        if self.watches.get(&descriptor).is_some_and(|watch| watch.waiting.is_empty()) {
            let _ = self.look_for(descriptor, 0);
            let place = self.watches.remove(&descriptor).map_or(0, |watch| watch.place as usize);
            self.events.get_mut(place).filter(|event| event.u64 == descriptor as u64).into_iter().for_each(|event| event.u64 = GONE);
        }
    }

    /// Goes on with what waits for a descriptor.
    fn fire(&mut self, descriptor: RawFd, fired: u32, buffers: &mut Buffers, done: &mut Vec<Done>) {
        let Some(watch) = self.watches.get_mut(&descriptor) else { return };
        let (mut is_wanted, mut is_shared, mut wanted) = (false, false, 0);
        watch.waiting.retain(|tag| {
            let place = &mut self.works[tag as usize];
            let Some(work) = place else { return false };
            let events = work.wanted().1;
            wanted |= events;
            if fired & (events | BROKEN) == 0 {
                return true;
            }
            is_wanted = true;
            is_shared |= work.is_shared();
            let last = work.go_on(tag, fired, buffers, done);
            if let Some((result, flags)) = last {
                *place = None;
                done.push((tag, result, flags));
            }
            last.is_none()
        });
        if !is_wanted {
            // Nobody waits for this any more, and epoll would say it again and again. Until then it costs nothing to leave it,
            // and mostly somebody waits for it again soon.
            let _ = self.look_for(descriptor, wanted);
        } else if is_shared {
            self.leave(descriptor);
        }
    }
}

#[test]
fn a_ring_that_reports_the_operations_but_refuses_buffers_needs_epoll() {
    use io_uring::register::Restriction;
    let Ok(ring) = IoUring::builder().setup_r_disabled().build(8) else { return };
    const REGISTER_PROBE: u8 = 8;
    ring.submitter().register_restrictions(&mut [Restriction::register_op(REGISTER_PROBE)]).unwrap();
    ring.submitter().register_enable_rings().unwrap();
    ring.submitter().register_probe(&mut Probe::new()).unwrap();
    assert!(try_ring(ring).is_err());
}

#[test]
fn whoever_has_waited_longest_comes_first() {
    use std::{io::Write, os::unix::net::UnixStream};
    const COUNT: u64 = 280;
    let (mut epoll, mut buffers) = (Epoll::new().unwrap(), Buffers::new(None).unwrap());
    let mut pairs: Vec<_> = (0..COUNT).map(|_| UnixStream::pair().unwrap()).collect();
    let own: Vec<_> = pairs.iter().map(|(own, _)| own.as_raw_fd()).collect();
    // They get their answers from the last to the first, and ask again from the first to the last. Every other answer is a file, which
    // goes out in another way.
    let sends = own.iter().rev().enumerate().map(|(place, &to)| match place % 2 {
        0 => Job::Start(COUNT, Ask::Send { to, bytes: b"One".as_ptr(), length: 3, more: false }),
        _ => Job::Sent(to),
    });
    let receive = |&from| Ask::Receive { from, kind: Kind::Short, always: false, later: true };
    let mut jobs: Vec<_> = sends.chain((0..).zip(own.iter().map(receive)).map(|(tag, ask)| Job::Start(tag, ask))).collect();
    let mut done = Vec::new();
    epoll.work(&mut jobs, &mut buffers, &mut done);
    pairs.iter_mut().for_each(|(_, other)| other.write_all(b"Two").unwrap());
    done.clear();
    epoll.look(true, false).unwrap();
    let mut room = usize::MAX;
    while epoll.hear(&mut room, &mut buffers, &mut done) {}
    assert!(done.iter().map(|&(tag, ..)| tag).eq((0..COUNT).rev()), "{done:?}");
}

#[test]
fn what_epoll_said_about_a_closed_descriptor_does_not_reach_the_next_one_with_its_number() {
    use std::{io::Write, os::unix::net::UnixStream};
    // With so many the list has to grow, and then epoll names some of them more than once.
    const COUNT: u64 = 40;
    let (mut epoll, mut buffers, mut done) = (Epoll::new().unwrap(), Buffers::new(None).unwrap(), Vec::new());
    let mut pairs: Vec<_> = (0..=COUNT).map(|_| UnixStream::pair().unwrap()).collect();
    let high = crate::net::far_copy(&pairs[COUNT as usize].0, 2);
    let ready = |tag, descriptor| Job::Start(tag, Ask::Ready { descriptor, events: libc::POLLIN });
    let mut jobs = vec![ready(COUNT, high)];
    jobs.extend((0..COUNT).map(|tag| ready(tag, pairs[tag as usize].0.as_raw_fd())));
    epoll.work(&mut jobs, &mut buffers, &mut done);
    pairs.iter_mut().for_each(|(_, other)| other.write_all(b"One").unwrap());
    epoll.look(true, false).unwrap();
    epoll.work(&mut vec![Job::Close(high)], &mut buffers, &mut done);
    let (next, _quiet) = UnixStream::pair().unwrap();
    // SAFETY: the number is free, as said above.
    assert_eq!(unsafe { libc::dup2(next.as_raw_fd(), high) }, high);
    epoll.work(&mut vec![ready(COUNT + 1, high)], &mut buffers, &mut done);
    let mut room = usize::MAX;
    while epoll.hear(&mut room, &mut buffers, &mut done) {}
    // The place it had is no longer there after a rest.
    epoll.rest();
    epoll.work(&mut vec![Job::Close(high)], &mut buffers, &mut done);
    done.sort_unstable();
    let expected = (0..COUNT + 2).map(|tag| (tag, if tag < COUNT { libc::POLLIN.into() } else { -libc::ECANCELED }, 0));
    assert_eq!(done, expected.collect::<Vec<_>>());
}

#[test]
fn in_a_crowd_only_as_many_are_read_as_there_is_room_for() {
    use std::{io::Write, os::unix::net::UnixStream};
    const COUNT: usize = CROWD + 40;
    crate::net::expect_connections(3 * COUNT);
    let (mut epoll, mut buffers, mut done) = (Epoll::new().unwrap(), Buffers::new(None).unwrap(), Vec::new());
    let mut pairs: Vec<_> = (0..COUNT).map(|_| UnixStream::pair().unwrap()).collect();
    // The last one leads to an application, and something was sent to it last.
    let to = pairs[COUNT - 1].0.as_raw_fd();
    epoll.watch(to).is_made = true;
    let ready =
        |(tag, (own, _)): (u64, &(UnixStream, _))| Job::Start(tag, Ask::Ready { descriptor: own.as_raw_fd(), events: libc::POLLIN });
    let mut jobs: Vec<_> = (0..).zip(&pairs).map(ready).chain([Job::Sent(to)]).collect();
    epoll.work(&mut jobs, &mut buffers, &mut done);
    pairs.iter_mut().for_each(|(_, other)| other.write_all(b"One").unwrap());
    epoll.look(true, false).unwrap();
    let mut room = 100;
    while epoll.hear(&mut room, &mut buffers, &mut done) && room > 0 {}
    assert_eq!((done.len(), done[0].0, room), (101, COUNT as u64 - 1, 0));
    // The old configuration can ask for a rest while the worker is still busy with this list.
    epoll.rest();
    epoll.look(false, false).unwrap();
    room = 1;
    while epoll.hear(&mut room, &mut buffers, &mut done) {}
    assert_eq!(done.len(), 102);
    // The others are named again, and none of them gets lost.
    while done.len() < COUNT {
        epoll.look(true, false).unwrap();
        room = COUNT;
        while epoll.hear(&mut room, &mut buffers, &mut done) {}
    }
    done.sort_unstable();
    assert!(done.iter().map(|&(tag, ..)| tag).eq(0..COUNT as u64), "{done:?}");
}
