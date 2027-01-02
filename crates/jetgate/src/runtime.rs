//! Runs the tasks of one worker. A task waits for the kernel, for a time or for another task, and costs nothing meanwhile.
//!
//! What a task waits for remembers the task that asked, so nothing here needs a waker. Being called too often does no harm:
//! everything that can be waited for looks again.
use crate::{
    buffers::{Buffers, Kind, Lent},
    datagram::Message,
    epoll::{self, Epoll, Job},
    memory, net, own,
    part::{Part, Text},
    reuse::Reused,
    slab::Slab,
};
use io_uring::{IoUring, cqueue, opcode, squeue, types};
use std::{
    alloc::{self, Layout},
    cell::{Cell, RefCell},
    collections::VecDeque,
    fs::File,
    future::{Future, poll_fn},
    io::{self, ErrorKind},
    marker::PhantomData,
    mem,
    os::fd::{AsRawFd, OwnedFd, RawFd},
    panic::{AssertUnwindSafe, catch_unwind},
    pin::Pin,
    ptr::NonNull,
    rc::Rc,
    sync::{
        Arc,
        atomic::{
            AtomicBool,
            Ordering::{Acquire, Release},
        },
    },
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};

const NOBODY: u32 = u32::MAX;
/// How often tasks can wake each other before the kernel is called.
const ROUNDS: usize = 4;
/// So many results of one operation may wait for their task. Then the kernel has to stop.
const AHEAD: usize = 8;
/// How many pieces of memory for texts are kept for later, and how large they may be.
const KEPT: usize = 64;
const KEPT_SIZE: usize = 32 * 1024;
/// So much all of these texts may hold together.
const KEPT_TOGETHER: usize = 256 * 1024;
/// So much of new memory may wait to be sent, over epoll. The kernel copies it, so the next answers can have the same memory, which is
/// still in the cache of the processor. With a limit for their number alone, all long answers of a round would be there at the same time.
const MUCH: usize = 64 * 1024;
/// So much when only `FEW` have something to say. Then the first answers leave while the last questions are still read, and all of them
/// need less memory. With more, the kernel is faster when it sends many at once.
const LITTLE: usize = 16 * 1024;
const FEW: usize = 64;
/// So many results at most come early because of that, before the others get their turn.
const EARLY: usize = 64;
/// The same for all other memory. Its sizes are rounded up to the next step, so that few of them are enough for everything.
const STEP: usize = 64;
const STEPS: usize = 96;
/// So many new requests may begin before the kernel is called again. With fewer at a time, the application falls asleep between them,
/// and to wake it costs more than the wait saves.
const NEW: u32 = 128;
/// While no more than so many handshakes wait, one begins in each round. With more, one for each so many of them, up to `MOST_HEAVY`.
const FEW_HEAVY: usize = 64;
const MOST_HEAVY: usize = 16;
/// Requests with long heads begin in one round until so much time has passed.
const MOMENT: Duration = Duration::from_millis(1);
/// How many rounds may pass without a free buffer.
const PATIENCE: u8 = 2;
/// `IORING_ENTER_GETEVENTS`. A call without it that hands nothing over does not make the kernel say what has come.
const HEAR: u32 = 1;
/// How exact time limits are, in milliseconds.
const TICK: u64 = 250;
const SLOTS: u64 = 256;
const NEVER: u64 = u64::MAX;
/// The wheel looks this often at a task that waits for a client to take something, in ticks.
const LOOK: u64 = 1000 / TICK;
/// A client who has taken nothing for so many ticks has to go when others need what the answer holds, when nearly nothing is left, and when the
/// connection waits for much more than others at that time.
const HURRY: u64 = 5 * LOOK;
const RUSH: u64 = 2 * LOOK;
const DASH: u64 = LOOK / 2;
/// `IORING_RECVSEND_POLL_FIRST`: nothing can be there yet, so wait without looking.
const WAIT_FIRST: u16 = 1;

/// Tells a worker that one of its tasks is called.
const WAKE: u32 = 0xff_ffff;

// What a completion is about. Zero stands for an operation, whose number follows.
const IGNORED: u64 = 1;
const TIME: u64 = 2;
const HEARD: u64 = 3;
const UNHEARD: u64 = 4;

thread_local! {
    static HERE: Cell<Option<&'static Runtime>> = const { Cell::new(None) };
}

/// The runtime of this worker.
pub fn here() -> &'static Runtime {
    HERE.get().expect("only a worker runs tasks")
}

/// Memory for a text, used if there is some.
pub fn spare_text() -> Vec<u8> {
    let Some(runtime) = HERE.get() else { return Vec::new() };
    let Some(text) = runtime.texts.borrow_mut().pop() else { return Vec::new() };
    runtime.kept.set(runtime.kept.get() - text.capacity());
    text
}

pub fn keep_text(mut text: Vec<u8>) {
    if let Some(runtime) = HERE.get()
        && (1..=KEPT_SIZE).contains(&text.capacity())
    {
        let mut texts = runtime.texts.borrow_mut();
        let together = runtime.kept.get() + text.capacity();
        if texts.len() < KEPT && together <= KEPT_TOGETHER {
            text.clear();
            texts.push(text);
            runtime.kept.set(together);
        }
    }
}

/// The size that memory for this has, and where it is kept.
fn rounded(layout: Layout) -> (Layout, Option<usize>) {
    let steps = layout.size().div_ceil(STEP);
    let place = (1..=STEPS).contains(&steps).then(|| steps - 1);
    let size = if place.is_some() { steps * STEP } else { layout.size() };
    // It only fails for sizes that no value can have.
    (Layout::from_size_align(size.max(1), layout.align().max(16)).unwrap_or(layout), place.filter(|_| layout.align() <= 16))
}

/// Pieces of memory of one size that nobody uses. Each says where the next one is, so a list of them costs nothing.
struct Rooms {
    first: Option<NonNull<u8>>,
    count: u8,
}

impl Rooms {
    const NONE: Self = Self { first: None, count: 0 };

    /// # Safety
    /// Nobody may use this piece, and a pointer has to fit into it.
    unsafe fn push(&mut self, room: NonNull<u8>) {
        // SAFETY: as above. Every piece is aligned to 16 bytes.
        unsafe { room.cast::<Option<NonNull<u8>>>().write(self.first) };
        (self.first, self.count) = (Some(room), self.count + 1);
    }

    fn pop(&mut self) -> Option<NonNull<u8>> {
        let room = self.first?;
        // SAFETY: `push` has written this, and nobody had the piece since then.
        self.first = unsafe { room.cast::<Option<NonNull<u8>>>().read() };
        self.count -= 1;
        Some(room)
    }
}

/// Memory for anything else, used if there is some.
pub fn spare_room(layout: Layout) -> NonNull<u8> {
    let (layout, place) = rounded(layout);
    let spare = HERE.get().zip(place).and_then(|(runtime, place)| runtime.rooms.borrow_mut()[place].pop());
    // SAFETY: the size is not zero.
    spare.unwrap_or_else(|| NonNull::new(unsafe { alloc::alloc(layout) }).unwrap_or_else(|| alloc::handle_alloc_error(layout)))
}

/// Keeps such memory for the next one that needs as much.
///
/// # Safety
/// It must have come from `spare_room` with the same layout, and nobody may use it any more.
pub unsafe fn keep_room(room: NonNull<u8>, layout: Layout) {
    let (layout, place) = rounded(layout);
    if let Some((runtime, place)) = HERE.get().zip(place) {
        let rooms = &mut runtime.rooms.borrow_mut()[place];
        if usize::from(rooms.count) < KEPT {
            // SAFETY: the piece has at least the size of a step, and nobody uses it.
            return unsafe { rooms.push(room) };
        }
    }
    // SAFETY: it was allocated with this layout.
    unsafe { alloc::dealloc(room.as_ptr(), layout) };
}

/// What the kernel can be asked for.
pub enum Ask {
    /// Every connection that comes in at a listener.
    Accept(RawFd),
    /// What comes in at a socket: `always`, or once. With `later`, nothing can be there yet.
    Receive {
        from: RawFd,
        kind: Kind,
        always: bool,
        later: bool,
    },
    /// Sending all of this.
    Send {
        to: RawFd,
        bytes: *const u8,
        length: usize,
        more: bool,
    },
    Connect {
        socket: RawFd,
        address: *const libc::sockaddr,
        length: u32,
    },
    /// Reading a file from this place on.
    Read {
        file: RawFd,
        at: u64,
        room: *mut u8,
        length: usize,
    },
    /// Writing this into a file from this place on.
    Write {
        file: RawFd,
        at: u64,
        bytes: *const u8,
        length: usize,
    },
    /// Every datagram that comes in at a socket. See `datagrams` for what the message has to say.
    Datagrams(RawFd, *const libc::msghdr),
    /// Sending one message to the address that it names.
    Message(RawFd, *const libc::msghdr),
    /// The moment when a descriptor is ready for this.
    Ready {
        descriptor: RawFd,
        events: i16,
    },
    /// The end of a time.
    Pass(*const types::Timespec),
}

/// What the kernel uses until an operation is finished.
pub enum Keep {
    Nothing,
    /// Gone as soon as it was sent. The connection may wait for a long time then, and must not hold a buffer that others need.
    Part(Part),
    /// Whoever sends it may want it back: see `take_back`.
    Request(Part),
    /// The same for what goes into a file. Without the file, its number could belong to another one before the kernel has looked at it.
    File(Part, #[expect(dead_code, reason = "only kept")] Arc<File>),
    /// Memory that it writes into, and the file that this comes from. The number of the file counts as with `File`.
    Room(Text, #[expect(dead_code, reason = "only kept")] Arc<File>),
    /// A socket of our own, for the same reason.
    Link(#[expect(dead_code, reason = "only kept")] Rc<OwnedFd>),
    Address(#[expect(dead_code, reason = "only kept")] Box<libc::sockaddr_storage>),
    Time(#[expect(dead_code, reason = "only kept")] Box<types::Timespec>),
    Message(Box<Message>),
}

struct Task {
    /// Not here while it runs.
    future: Option<Reused<dyn Future<Output = ()>>>,
    /// The tick at which its time is up.
    due: u64,
    /// The tick from which on a client has taken nothing, if it waits for one, and what the client had taken by then.
    since: u64,
    client: Option<RawFd>,
    taken: u64,
    /// Whether the connection waits for much more than this.
    is_large: bool,
    /// The tick at which the wheel looks at it, and those before and after it that are looked at then too.
    looked: u64,
    before: u32,
    after: u32,
    expired: bool,
    /// Whether it is called then in any case.
    is_reminded: bool,
    /// Whether it makes an answer smaller. Only some can do that at the same time.
    has_encoder: bool,
}

struct Operation {
    waiting: u32,
    result: Option<(i32, u32)>,
    more_results: VecDeque<(i32, u32)>,
    finished: bool,
    /// The kernel was asked to stop.
    stopping: bool,
    /// Nobody wants the results any more.
    forgotten: bool,
    /// Its results are descriptors.
    accepts: bool,
    keep: Keep,
}

/// Remembers when to look at which task.
struct Wheel {
    /// The first task for each of the next ticks.
    slots: [u32; SLOTS as usize],
    /// The last tick that was dealt with.
    seen: u64,
    /// The ticks at which the kernel calls, the next one last.
    calls: Vec<u64>,
}

impl Wheel {
    /// Puts a task that is in no chain into the one of this tick.
    fn enter(&mut self, tasks: &mut Slab<Task>, number: u32, tick: u64) {
        let first = mem::replace(&mut self.slots[(tick % SLOTS) as usize], number);
        if let Some(task) = tasks.get_mut(first) {
            task.before = number;
        }
        let task = &mut tasks[number];
        (task.looked, task.before, task.after) = (tick, NOBODY, first);
    }

    /// Takes a task out of the chain that it is in, if it is in one.
    fn leave(&mut self, tasks: &mut Slab<Task>, number: u32) {
        let Some(task) = tasks.get_mut(number).filter(|task| task.looked != NEVER) else { return };
        let (tick, before, after) = (mem::replace(&mut task.looked, NEVER), task.before, task.after);
        if let Some(task) = tasks.get_mut(after) {
            task.before = before;
        }
        match tasks.get_mut(before) {
            Some(task) => task.after = after,
            None => self.slots[(tick % SLOTS) as usize] = after,
        }
    }
}

pub struct Runtime {
    tasks: RefCell<Slab<Task>>,
    ready: RefCell<Vec<u32>>,
    /// Those that go on once the kernel has got what was asked of it until now.
    later: RefCell<Vec<u32>>,
    /// An empty list whose memory is used again.
    spare: Cell<Vec<u32>>,
    /// The task that runs.
    current: Cell<u32>,
    /// Those who wait for their turn to begin something new, the one whose turn it is, and what may still begin now.
    newcomers: RefCell<VecDeque<u32>>,
    /// Those whose beginning takes long, such as a handshake.
    heavies: RefCell<VecDeque<u32>>,
    /// Those whose beginning may take long: requests with a long head.
    longs: RefCell<VecDeque<u32>>,
    called: Cell<u32>,
    places: Cell<u32>,
    operations: RefCell<Slab<Operation>>,
    /// What the kernel is asked for with the next call.
    queue: RefCell<Vec<squeue::Entry>>,
    /// What epoll is asked for instead, where there is no io_uring.
    jobs: Option<&'static RefCell<Vec<Job>>>,
    buffers: RefCell<Buffers>,
    /// Those that found no buffer, for each kind, and for how many rounds there has been none.
    starving: [RefCell<VecDeque<u32>>; Kind::ALL.len()],
    hungry: [Cell<u8>; Kind::ALL.len()],
    has_no_buffers: Cell<bool>,
    texts: RefCell<Vec<Vec<u8>>>,
    /// The size of all of them together.
    kept: Cell<usize>,
    /// So much waits to be sent.
    heavy: Cell<usize>,
    /// With so much it leaves at once.
    much: Cell<usize>,
    /// The first ones have one step, the next ones two, and so on.
    rooms: RefCell<[Rooms; STEPS]>,
    /// Whether the kernel has told of more than was looked at until now.
    has_more: Cell<bool>,
    /// How often bytes have come in.
    received: Cell<u64>,
    /// Several configurations can finish their work during the same turn after a reload.
    pending_rests: Cell<usize>,
    /// The last tick at which an answer stayed as it was because all encoders were in use.
    lacked: Cell<u64>,
    /// Milliseconds since the system started, and since 1970.
    now: Cell<u64>,
    time: Cell<u64>,
    wheel: RefCell<Wheel>,
    pause: Cell<types::Timespec>,
    listen: fn(u32, i32, bool),
    ring: RawFd,
}

/// So many results the kernel can lay down at once. The rest waits in a list of its own until the next call. In the tests it soon comes to that.
const RESULTS: u32 = if cfg!(test) { 256 } else { 2048 };

/// A ring as the workers need it.
pub fn ring() -> io::Result<IoUring> {
    let mut builder = IoUring::builder();
    // With the flag a worker also hears what has come while some of its tasks go on and on. Otherwise only a call that waits does.
    builder.setup_single_issuer().setup_defer_taskrun().setup_taskrun_flag().setup_submit_all().setup_cqsize(RESULTS);
    builder.build(256)
}

type Listen = fn(u32, i32, bool);

/// Makes the runtime of this worker.
/// In a call of its own: what a worker needs for its start should not lie on its stack for as long as it runs.
#[inline(never)]
fn begin(buffers: Buffers, jobs: Option<&'static RefCell<Vec<Job>>>, listen: Listen, ring: RawFd) -> &'static Runtime {
    // Used until the process ends.
    let runtime: &Runtime = Box::leak(Box::new(Runtime {
        tasks: RefCell::default(),
        ready: RefCell::default(),
        later: RefCell::default(),
        spare: Cell::default(),
        current: Cell::new(NOBODY),
        newcomers: RefCell::default(),
        heavies: RefCell::default(),
        longs: RefCell::default(),
        called: Cell::new(NOBODY),
        places: Cell::new(NEW),
        operations: RefCell::default(),
        queue: RefCell::default(),
        jobs,
        buffers: RefCell::new(buffers),
        starving: Default::default(),
        hungry: Default::default(),
        has_no_buffers: Cell::new(false),
        texts: RefCell::default(),
        kept: Cell::new(0),
        heavy: Cell::new(0),
        much: Cell::new(LITTLE),
        rooms: RefCell::new([Rooms::NONE; STEPS]),
        has_more: Cell::new(false),
        received: Cell::new(0),
        pending_rests: Cell::new(0),
        lacked: Cell::new(0),
        now: Cell::new(0),
        time: Cell::new(0),
        wheel: RefCell::new(Wheel { slots: [NOBODY; SLOTS as usize], seen: 0, calls: Vec::new() }),
        pause: Cell::new(types::Timespec::new()),
        listen,
        ring,
    }));
    HERE.set(Some(runtime));
    runtime.look_at_clocks();
    runtime.wheel.borrow_mut().seen = runtime.now.get() / TICK;
    runtime
}

/// Runs a worker until something fails that cannot be mended. `start` begins the first tasks. `listen` gets what other workers
/// tell this one, and, with `false`, what this one could not tell another.
/// A runtime for a thread that is no worker and only looks at what would happen. Nothing that is begun with it goes on.
pub fn stand_in() -> io::Result<()> {
    if HERE.get().is_none() {
        begin(Buffers::new(None)?, None, |_, _, _| {}, -1);
    }
    Ok(())
}

pub fn run(listen: Listen, start: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
    if epoll::is_needed() {
        return run_with_epoll(listen, start);
    }
    let mut ring = ring()?;
    let descriptor = ring.as_raw_fd();
    let (mut submitter, mut submissions, mut completions) = ring.split();
    // Saves the kernel a look at the table of descriptors with every call. It works without.
    let _ = submitter.register_ring_fd();
    let runtime = begin(Buffers::new(Some(descriptor))?, None, listen, descriptor);
    start()?;
    net::forget_stack();
    loop {
        let is_idle = runtime.go_round(|| ());
        let (has_work, wanted) = {
            let mut queue = runtime.queue.borrow_mut();
            let now = queue.len().min(submissions.capacity() - submissions.len());
            // SAFETY: what the entries point to is kept until they are finished.
            unsafe { submissions.push_multiple(&queue[..now]) }.map_err(io::Error::other)?;
            submissions.sync();
            queue.drain(..now);
            (!submissions.is_empty(), usize::from(queue.is_empty() && is_idle))
        };
        let is_called = has_work || wanted > 0;
        if is_called {
            go_on(submitter.submit_and_wait(wanted))?;
        }
        if runtime.begin_heavy() || !is_called {
            // SAFETY: there is nothing to read.
            go_on(unsafe { submitter.enter::<()>(0, 0, HEAR, None) })?;
        }
        submissions.sync();
        completions.sync();
        runtime.resume();
        runtime.look_at_clocks();
        while let Some(event) = completions.next() {
            // What had no place comes with the next call, and nobody has seen it yet.
            runtime.has_more.set(!completions.is_empty() || submissions.cq_overflow());
            runtime.complete(event.user_data(), event.result(), event.flags());
        }
        // The buffers of such results are full, and nobody has counted them.
        if !submissions.cq_overflow() {
            runtime.rest();
        }
    }
}

/// Whether to go on after a call of the kernel. Some of them only have to be repeated.
fn go_on(result: io::Result<usize>) -> io::Result<()> {
    match result {
        Err(e) if ![libc::EINTR, libc::EBUSY, libc::EAGAIN].contains(&e.raw_os_error().unwrap_or(0)) => Err(e),
        _ => Ok(()),
    }
}

/// The same where there is no io_uring.
fn run_with_epoll(listen: Listen, start: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
    let mut epoll = Epoll::new()?;
    let jobs: &RefCell<Vec<Job>> = Box::leak(Box::default());
    let runtime = begin(Buffers::new(None)?, Some(jobs), listen, epoll.number());
    let mut done = Vec::new();
    start()?;
    net::forget_stack();
    loop {
        let is_idle = runtime.go_round(|| {
            if runtime.heavy.get() >= runtime.much.get() {
                runtime.do_jobs(&mut epoll, jobs, &mut done);
                runtime.deal_with(&mut epoll, jobs, &mut done);
            }
        });
        runtime.do_jobs(&mut epoll, jobs, &mut done);
        let is_late = runtime.begin_heavy();
        if is_late {
            runtime.do_jobs(&mut epoll, jobs, &mut done);
        }
        epoll.look(is_idle && done.is_empty(), is_late)?;
        runtime.much.set(if epoll.waiting() > FEW { MUCH } else { LITTLE });
        runtime.resume();
        runtime.look_at_clocks();
        // Whoever has been read holds a buffer until it is his turn. Without this, some would find none and be overtaken by others.
        let mut room = (NEW as usize).saturating_sub(runtime.newcomers.borrow().len());
        while epoll.hear(&mut room, &mut runtime.buffers.borrow_mut(), &mut done) {
            // First what has come, then what became of the answers, which frees their buffers.
            for _ in 0..2 {
                runtime.deal_with(&mut epoll, jobs, &mut done);
                if !epoll.is_urgent(&jobs.borrow()) {
                    break;
                }
                runtime.do_jobs(&mut epoll, jobs, &mut done);
            }
        }
        epoll.call(&mut runtime.buffers.borrow_mut(), &mut done);
        runtime.deal_with(&mut epoll, jobs, &mut done);
        if runtime.rest() {
            epoll.rest();
        }
    }
}

fn tag(about: u64, what: u32, value: u32) -> u64 {
    about << 56 | u64::from(what & 0xff_ffff) << 32 | u64::from(value)
}

pub fn clock(which: libc::clockid_t) -> libc::timespec {
    let mut time = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: there is room for the answer.
    unsafe { libc::clock_gettime(which, &raw mut time) };
    time
}

/// The milliseconds of such a clock.
pub fn millis(which: libc::clockid_t) -> u64 {
    let time = clock(which);
    time.tv_sec as u64 * 1000 + time.tv_nsec as u64 / 1_000_000
}

impl Runtime {
    pub fn look_at_clocks(&self) {
        self.now.set(millis(libc::CLOCK_MONOTONIC_COARSE));
        self.time.set(millis(libc::CLOCK_REALTIME_COARSE));
    }

    /// Milliseconds since some fixed time. Exact to a few of them.
    pub fn now(&self) -> u64 {
        self.now.get()
    }

    /// Milliseconds since 1970. Exact to a few of them.
    pub fn time(&self) -> u64 {
        self.time.get()
    }

    /// Seconds since 1970.
    pub fn second(&self) -> u64 {
        self.time.get() / 1000
    }

    // Memory.

    /// How often bytes have come in until now.
    pub fn received(&self) -> u64 {
        self.received.get()
    }

    /// Nobody needs this worker for now, so it gives back what it keeps for the next requests.
    pub fn rest_soon(&self) {
        self.pending_rests.set(self.pending_rests.get() + 1);
    }

    /// Does that, and returns whether. It has to come when everything that the kernel has said is dealt with, so that no buffer holds
    /// anything.
    fn rest(&self) -> bool {
        let count = self.pending_rests.replace(0);
        if count == 0 {
            return false;
        }
        self.texts.take();
        self.kept.set(0);
        for (place, rooms) in self.rooms.borrow_mut().iter_mut().enumerate() {
            // It never fails, as in `rounded`.
            let Ok(layout) = Layout::from_size_align((place + 1) * STEP, 16) else { continue };
            while let Some(room) = rooms.pop() {
                // SAFETY: each was allocated with this layout, and nobody has it now.
                unsafe { alloc::dealloc(room.as_ptr(), layout) };
            }
        }
        self.buffers.borrow_mut().rest();
        own::rest();
        net::forget_stack();
        memory::rest(count);
        true
    }

    // Tasks.

    /// Runs the tasks that can go on, and those that they wake, and does this after each of them. Returns whether none is left that could.
    fn go_round(&self, mut after: impl FnMut()) -> bool {
        // Each call of the kernel costs as much as some of them. But what they have asked for should not wait too long either.
        for _ in 0..ROUNDS {
            let mut round = self.ready.replace(self.spare.take());
            let is_over = round.is_empty();
            round.drain(..).for_each(|task| {
                self.poll(task);
                after();
            });
            self.spare.set(round);
            if is_over {
                break;
            }
        }
        while self.places.get() > 0
            && let Some(task) = self.pop_newcomer()
        {
            self.called.set(task);
            self.poll(task);
            after();
        }
        self.called.set(NOBODY);
        self.places.set(NEW);
        let is_done = self.feed() && [&self.newcomers, &self.longs, &self.heavies].iter().all(|waiting| waiting.borrow().is_empty());
        is_done && self.ready.borrow().is_empty() && self.later.borrow().is_empty()
    }

    fn pop_newcomer(&self) -> Option<u32> {
        self.newcomers.borrow_mut().pop_front()
    }

    /// Has those begin that take long. Returns whether there was one. What was asked of the kernel should be on its way by then, and
    /// afterwards the kernel has to be asked what has come meanwhile: a handshake takes as long as ten requests, so a request must not
    /// wait for more than one. Only when many have come at once do several begin, or the last of them would wait for thousands of rounds.
    /// Nobody knows how long it takes to judge a long head. Many are judged quickly, and of the others one begins in each round.
    fn begin_heavy(&self) -> bool {
        let many = self.heavies.borrow().len().div_ceil(FEW_HEAVY).min(MOST_HEAVY);
        for _ in 0..many {
            self.call_first(&self.heavies);
        }
        let has_long = !self.longs.borrow().is_empty();
        if has_long {
            let since = Instant::now();
            while self.call_first(&self.longs) && since.elapsed() < MOMENT {}
        }
        many > 0 || has_long
    }

    /// Has the task go on that has waited longest here, if there is one.
    fn call_first(&self, waiting: &RefCell<VecDeque<u32>>) -> bool {
        let Some(task) = waiting.borrow_mut().pop_front() else { return false };
        self.called.set(task);
        self.poll(task);
        self.called.set(NOBODY);
        true
    }

    /// Lets those go on that have waited for a call of the kernel.
    fn resume(&self) {
        self.ready.borrow_mut().append(&mut self.later.borrow_mut());
    }

    /// Starts a task. It runs for the first time when the present one waits.
    pub fn spawn(&self, future: impl Future<Output = ()> + 'static) -> u32 {
        let future = Some(Reused::room().fill(future).into_task());
        let task = Task {
            future,
            due: NEVER,
            since: NEVER,
            client: None,
            taken: 0,
            is_large: false,
            looked: NEVER,
            before: NOBODY,
            after: NOBODY,
            expired: false,
            is_reminded: false,
            has_encoder: false,
        };
        let number = self.tasks.borrow_mut().insert(task);
        self.ready.borrow_mut().push(number);
        number
    }

    fn poll(&self, number: u32) {
        let Some(mut future) = self.tasks.borrow_mut().get_mut(number).and_then(|task| task.future.take()) else { return };
        let outer = self.current.replace(number);
        let result = catch_unwind(AssertUnwindSafe(|| Pin::new(&mut future).poll(&mut Context::from_waker(Waker::noop()))));
        if matches!(result, Ok(Poll::Pending)) {
            self.tasks.borrow_mut()[number].future = Some(future);
        } else {
            // What it held may still ask the kernel for something.
            let _ = catch_unwind(AssertUnwindSafe(|| drop(future)));
            let mut tasks = self.tasks.borrow_mut();
            self.wheel.borrow_mut().leave(&mut tasks, number);
            tasks.remove(number);
        }
        self.current.set(outer);
    }

    /// The number of the task that runs.
    pub fn current(&self) -> u32 {
        self.current.get()
    }

    /// Has a task look again at what it waits for.
    pub fn wake(&self, task: u32) {
        if task != NOBODY {
            self.ready.borrow_mut().push(task);
        }
    }

    /// Has all tasks look again. They do so when something has changed that nobody could tell each of them.
    pub fn wake_all(&self) {
        self.ready.borrow_mut().extend(self.tasks.borrow().numbers());
    }

    // Time.

    /// From now on, whatever this task waits for fails once this much time has passed.
    pub fn limit(&self, time: Duration) {
        self.wait_until(time, NEVER, None, false);
    }

    /// The same for a wait until a client takes something, over this connection if it has that for itself. It ends earlier if others need what this
    /// task holds, and the first to go are large connections.
    pub fn limit_client(&self, time: Duration, client: Option<RawFd>, is_large: bool) {
        self.wait_until(time, self.now.get() / TICK + 1, client, is_large);
        memory::watch();
    }

    fn wait_until(&self, time: Duration, since: u64, client: Option<RawFd>, is_large: bool) {
        let due = (self.now.get() + time.as_millis() as u64) / TICK + 1;
        let mut tasks = self.tasks.borrow_mut();
        let number = self.current.get();
        let Some(task) = tasks.get_mut(number) else { return };
        (task.due, task.since, task.client, task.taken, task.is_large, task.expired) = (due, since, client, 0, is_large, false);
        let next = due.min(since.saturating_add(if memory::is_used_up() { DASH } else { LOOK }));
        if next < task.looked {
            self.look_later(&mut tasks, number, next);
        }
    }

    /// Whether the current task makes an answer smaller.
    pub fn has_encoder(&self, has: bool) {
        if let Some(task) = self.tasks.borrow_mut().get_mut(self.current.get()) {
            task.has_encoder = has;
        }
    }

    /// Somebody would make an answer smaller now, but others have all the encoders.
    pub fn lacks_encoders(&self) {
        self.lacked.set(self.now.get() / TICK);
    }

    /// Has the current task called again after this time at the latest, whatever it waits for then.
    pub fn remind(&self, time: Duration) {
        let next = (self.now.get() + time.as_millis() as u64) / TICK + 1;
        let mut tasks = self.tasks.borrow_mut();
        let number = self.current.get();
        let Some(task) = tasks.get_mut(number) else { return };
        task.is_reminded = true;
        if next < task.looked {
            self.look_later(&mut tasks, number, next);
        }
    }

    /// From now on, this task waits as long as it takes.
    pub fn unlimited(&self) {
        if let Some(task) = self.tasks.borrow_mut().get_mut(self.current.get()) {
            (task.due, task.since, task.expired) = (NEVER, NEVER, false);
        }
    }

    /// Whether the time of the current task is up. Says so once.
    pub fn is_late(&self) -> bool {
        self.tasks.borrow_mut().get_mut(self.current.get()).is_some_and(|task| mem::take(&mut task.expired))
    }

    fn look_later(&self, tasks: &mut Slab<Task>, number: u32, tick: u64) {
        let mut wheel = self.wheel.borrow_mut();
        wheel.leave(tasks, number);
        let tick = tick.clamp(wheel.seen + 1, wheel.seen + SLOTS - 1);
        wheel.enter(tasks, number, tick);
        self.arm(&mut wheel, tick);
    }

    fn arm(&self, wheel: &mut Wheel, tick: u64) {
        if wheel.calls.last().is_none_or(|&next| tick < next) {
            wheel.calls.push(tick);
            // The clock that is read here can be a little behind. An entry that has not left yet may read this time instead of
            // its own, which only makes it come too early.
            let time = (tick * TICK).saturating_sub(self.now.get()) + 5;
            if let Some(jobs) = self.jobs {
                return jobs.borrow_mut().push(Job::Call(tag(TIME, 0, 0), time));
            }
            self.pause.set(types::Timespec::from(Duration::from_millis(time)));
            self.push(opcode::Timeout::new(self.pause.as_ptr()).build().user_data(tag(TIME, 0, 0)));
        }
    }

    /// Whether this task waits for a client who takes next to nothing, while others need what the task holds.
    fn has_to_go(&self, task: &mut Task, tick: u64) -> bool {
        let lacks_encoders = task.has_encoder && self.lacked.get() + HURRY > tick;
        let patience = match task.is_large {
            _ if task.since == NEVER => return false,
            true if memory::is_used_up() => DASH,
            is_large if memory::is_used_up() || is_large && memory::is_short() => RUSH,
            _ if memory::is_short() || lacks_encoders => HURRY,
            _ => return false,
        };
        // A large piece may leave for a long time, and only the kernel knows that it does.
        let taken = task.client.map_or(0, net::taken);
        if taken - task.taken.min(taken) > memory::least(patience * TICK) {
            (task.since, task.taken) = (tick, taken);
        }
        tick.saturating_sub(task.since) >= patience
    }

    /// Has the wheel look at all who wait for a client as soon as possible.
    pub fn hurry(&self) {
        let next = self.now.get() / TICK + 1;
        let mut tasks = self.tasks.borrow_mut();
        let waiting: Vec<_> = tasks.numbers().filter(|&number| tasks[number].since != NEVER && tasks[number].looked > next).collect();
        waiting.into_iter().for_each(|number| self.look_later(&mut tasks, number, next));
    }

    /// Looks at the tasks whose time may be up.
    fn turn(&self) {
        let now = self.now.get() / TICK;
        let mut has_clients = false;
        loop {
            let mut tasks = self.tasks.borrow_mut();
            let mut wheel = self.wheel.borrow_mut();
            // Nothing new comes to a tick that is looked at already.
            let number = wheel.slots[(wheel.seen % SLOTS) as usize];
            if number == NOBODY {
                if wheel.seen >= now {
                    break;
                }
                // After a long sleep, one turn sees every slot.
                wheel.seen = (wheel.seen + 1).max(now.saturating_sub(SLOTS - 1));
                continue;
            }
            let tick = wheel.seen;
            wheel.leave(&mut tasks, number);
            drop(wheel);
            let task = &mut tasks[number];
            let is_late = task.due <= tick || self.has_to_go(task, tick);
            if is_late {
                (task.due, task.since, task.expired) = (NEVER, NEVER, true);
            }
            let waits_for_client = task.since != NEVER;
            has_clients |= waits_for_client;
            let next = task.due.min(match waits_for_client {
                true if memory::is_used_up() => tick + 1,
                true => tick + LOOK,
                false => NEVER,
            });
            let is_called = mem::take(&mut task.is_reminded) || is_late;
            if next != NEVER {
                self.look_later(&mut tasks, number, next);
            }
            drop(tasks);
            if is_called {
                self.poll(number);
            }
        }
        if has_clients {
            memory::watch();
        }
        let mut wheel = self.wheel.borrow_mut();
        wheel.calls.pop();
        let seen = wheel.seen;
        if let Some(next) = (seen + 1..seen + SLOTS).find(|tick| wheel.slots[(tick % SLOTS) as usize] != NOBODY) {
            self.arm(&mut wheel, next);
        }
    }

    // The kernel.

    fn push(&self, entry: squeue::Entry) {
        self.queue.borrow_mut().push(entry);
    }

    /// Asks the kernel for something.
    pub fn ask(&self, ask: Ask, keep: Keep) -> Asked {
        let accepts = matches!(ask, Ask::Accept(_));
        let entry = match ask {
            Ask::Accept(listener) => opcode::AcceptMulti::new(types::Fd(listener)).flags(libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK).build(),
            Ask::Receive { from, kind, always: true, .. } => opcode::RecvMulti::new(types::Fd(from), kind as u16).build(),
            Ask::Receive { from, kind, later, .. } => {
                let e = opcode::Recv::new(types::Fd(from), std::ptr::null_mut(), 0).buf_group(kind as u16);
                e.ioprio(if later { WAIT_FIRST } else { 0 }).build().flags(squeue::Flags::BUFFER_SELECT)
            }
            Ask::Send { to, bytes, length, more } => {
                let flags = libc::MSG_NOSIGNAL | libc::MSG_WAITALL | if more { libc::MSG_MORE } else { 0 };
                opcode::Send::new(types::Fd(to), bytes, length as u32).flags(flags).build()
            }
            Ask::Connect { socket, address, length } => opcode::Connect::new(types::Fd(socket), address, length).build(),
            Ask::Read { file, at, room, length } => opcode::Read::new(types::Fd(file), room, length as u32).offset(at).build(),
            Ask::Write { file, at, bytes, length } => opcode::Write::new(types::Fd(file), bytes, length as u32).offset(at).build(),
            Ask::Datagrams(from, message) => opcode::RecvMsgMulti::new(types::Fd(from), message, Kind::Wide as u16).build(),
            Ask::Message(to, message) => opcode::SendMsg::new(types::Fd(to), message).build(),
            Ask::Ready { descriptor, events } => opcode::PollAdd::new(types::Fd(descriptor), events as u32).build(),
            Ask::Pass(time) => opcode::Timeout::new(time).build(),
        };
        if let Keep::Part(part) | Keep::Request(part) = &keep
            && !part.is_shared()
        {
            self.heavy.set(self.heavy.get() + part.len());
        }
        let number = self.operations.borrow_mut().insert(Operation {
            waiting: NOBODY,
            result: None,
            more_results: VecDeque::new(),
            finished: false,
            stopping: false,
            forgotten: false,
            accepts,
            keep,
        });
        match self.jobs {
            Some(jobs) => jobs.borrow_mut().push(Job::Start(number.into(), ask)),
            None => self.push(entry.user_data(u64::from(number))),
        }
        Asked { number, _worker: PhantomData }
    }

    fn cancel(&self, number: u32) {
        if let Some(jobs) = self.jobs {
            return jobs.borrow_mut().push(Job::Cancel(number.into()));
        }
        let entry = opcode::AsyncCancel::new(u64::from(number)).build().user_data(tag(IGNORED, 0, 0));
        self.push(entry.flags(squeue::Flags::SKIP_SUCCESS));
    }

    pub fn close(&self, descriptor: RawFd) {
        if let Some(jobs) = self.jobs {
            return jobs.borrow_mut().push(Job::Close(descriptor));
        }
        let entry = opcode::Close::new(types::Fd(descriptor)).build().user_data(tag(IGNORED, 0, 0));
        self.push(entry.flags(squeue::Flags::SKIP_SUCCESS));
    }

    /// Something was sent to this connection without asking for it here. Epoll has to know, so that whoever has waited longest comes first.
    pub fn note_sent(&self, to: RawFd) {
        if let Some(jobs) = self.jobs {
            jobs.borrow_mut().push(Job::Sent(to));
        }
    }

    /// The number under which other workers can tell this one something.
    pub fn ring(&self) -> RawFd {
        self.ring
    }

    /// Tells another worker something: 24 bits of `what`, but not all of them ones, and a value.
    pub fn tell(&self, ring: RawFd, what: u32, value: i32) {
        let (heard, unheard) = (tag(HEARD, what, value as u32), tag(UNHEARD, what, value as u32));
        if let Some(jobs) = self.jobs {
            return jobs.borrow_mut().push(Job::Tell(ring, heard, unheard));
        }
        let e = opcode::MsgRingData::new(types::Fd(ring), 0, heard, None).build();
        self.push(e.flags(squeue::Flags::SKIP_SUCCESS).user_data(unheard));
    }

    fn complete(&self, tag: u64, result: i32, flags: u32) {
        match tag >> 56 {
            0 => {}
            TIME if result == -libc::ETIME => return self.turn(),
            HEARD if tag >> 32 & 0xff_ffff == u64::from(WAKE) => return self.wake(tag as u32),
            // The worker is gone, and its tasks with it.
            UNHEARD if tag >> 32 & 0xff_ffff == u64::from(WAKE) => return,
            HEARD => return (self.listen)((tag >> 32) as u32 & 0xff_ffff, tag as i32, true),
            UNHEARD => return (self.listen)((tag >> 32) as u32 & 0xff_ffff, tag as i32, false),
            _ => return,
        }
        let number = tag as u32;
        if let Some(id) = cqueue::buffer_select(flags) {
            self.buffers.borrow_mut().count(id);
            self.received.set(self.received.get() + 1);
        }
        let mut operations = self.operations.borrow_mut();
        let Some(operation) = operations.get_mut(number) else { return };
        operation.finished = !cqueue::more(flags);
        if operation.forgotten {
            let accepts = operation.accepts;
            let done = if operation.finished { operations.remove(number) } else { None };
            drop(operations);
            drop(done);
            return self.waste(accepts, result, flags);
        }
        if operation.result.is_none() {
            operation.result = Some((result, flags));
        } else {
            operation.more_results.push_back((result, flags));
            if operation.more_results.len() >= AHEAD && !operation.finished && !mem::replace(&mut operation.stopping, true) {
                self.cancel(number);
            }
        }
        let waiting = mem::replace(&mut operation.waiting, NOBODY);
        let is_sent = operation.finished && matches!(operation.keep, Keep::Part(_));
        let sent = if is_sent { mem::replace(&mut operation.keep, Keep::Nothing) } else { Keep::Nothing };
        drop(operations);
        drop(sent);
        if waiting != NOBODY {
            self.poll(waiting);
        }
    }

    /// Has epoll do what was asked for.
    fn do_jobs(&self, epoll: &mut Epoll, jobs: &RefCell<Vec<Job>>, done: &mut Vec<epoll::Done>) {
        self.heavy.set(0);
        epoll.work(&mut jobs.borrow_mut(), &mut self.buffers.borrow_mut(), done);
    }

    /// Goes on with all of these results. When much waits to be sent, it leaves at once, and what became of it is dealt with too.
    fn deal_with(&self, epoll: &mut Epoll, jobs: &RefCell<Vec<Job>>, done: &mut Vec<epoll::Done>) {
        let (mut next, most) = (0, done.len() + EARLY);
        while let Some(&(tag, result, flags)) = done.get(next) {
            next += 1;
            self.has_more.set(next < done.len());
            self.complete(tag, result, flags);
            if self.heavy.get() >= self.much.get() && done.len() < most {
                self.do_jobs(epoll, jobs, done);
            }
        }
        done.clear();
    }

    /// Gives back what came with a result that nobody wants.
    fn waste(&self, accepts: bool, result: i32, flags: u32) {
        if let Some(id) = cqueue::buffer_select(flags) {
            self.give_back(id);
        } else if accepts && result >= 0 {
            self.close(result);
        }
    }

    // Buffers.

    /// Makes those of a kind that is not there from the start. `Ask::Datagrams` cannot do without.
    pub fn make_buffers(&self, kind: Kind) -> io::Result<()> {
        self.buffers.borrow_mut().make(kind)
    }

    pub fn give_back(&self, id: u16) {
        self.buffers.borrow_mut().give_back(id);
    }

    /// Has the current task called again when there is a buffer for it, or when it has to go on without one.
    pub fn starve(&self, kind: Kind) {
        self.starving[kind as usize].borrow_mut().push_back(self.current.get());
    }

    /// Whether whoever wants to receive has to do so without a buffer.
    pub fn has_no_buffers(&self) -> bool {
        self.has_no_buffers.get()
    }

    /// Lets as many of those that found no buffer ask again as there are free ones. Returns whether none of them is left.
    fn feed(&self) -> bool {
        for kind in Kind::ALL {
            let starving = &self.starving[kind as usize];
            let count = starving.borrow().len();
            if count == 0 {
                continue;
            }
            let free = self.buffers.borrow_mut().find(kind, count);
            // Those in use come back in the next round, unless they belong to slow connections, for which nobody should wait.
            let hungry = &self.hungry[kind as usize];
            hungry.set(if free == 0 { hungry.get() + 1 } else { 0 });
            let is_stuck = hungry.get() > PATIENCE;
            if is_stuck {
                hungry.set(0);
            }
            self.has_no_buffers.set(is_stuck);
            for _ in 0..if is_stuck { count } else { free.min(count) } {
                let task = starving.borrow_mut().pop_front();
                task.into_iter().for_each(|task| self.poll(task));
            }
            self.has_no_buffers.set(false);
        }
        self.starving.iter().all(|starving| starving.borrow().is_empty())
    }
}

/// Waits for the turn to begin something new. What has begun before goes first: it is over sooner then, and others can have its memory
/// and its connection to the application. However many come at once, only a few are under way.
pub struct Turn {
    weight: Weight,
    is_waiting: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum Weight {
    Light,
    Long,
    Heavy,
}

impl Turn {
    /// For a request.
    pub fn to_begin() -> Self {
        Self { weight: Weight::Light, is_waiting: false }
    }

    /// For a request with a long head. The others go first.
    pub fn to_begin_long() -> Self {
        Self { weight: Weight::Long, is_waiting: false }
    }

    /// For what takes as long as many requests. All of them go first.
    pub fn to_begin_heavy() -> Self {
        Self { weight: Weight::Heavy, is_waiting: false }
    }
}

impl Future for Turn {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, _: &mut Context) -> Poll<()> {
        let runtime = here();
        let current = runtime.current.get();
        let waiting = match self.weight {
            Weight::Light => &runtime.newcomers,
            Weight::Long => &runtime.longs,
            Weight::Heavy => &runtime.heavies,
        };
        let mut waiting = waiting.borrow_mut();
        let is_free = self.weight == Weight::Light && !self.is_waiting && runtime.places.get() > 0 && waiting.is_empty();
        if is_free || runtime.called.get() == current {
            runtime.called.set(NOBODY);
            runtime.places.set(runtime.places.get().saturating_sub(1));
            return Poll::Ready(());
        }
        if !mem::replace(&mut self.is_waiting, true) {
            waiting.push_back(current);
        }
        Poll::Pending
    }
}

/// An operation of the kernel. Dropping it before it is finished cancels it.
pub struct Asked {
    number: u32,
    _worker: PhantomData<*const ()>,
}

impl Asked {
    /// The next result and its flags. While there is none, the current task is called again when one comes.
    pub fn next(&self) -> Option<(i32, u32)> {
        let runtime = here();
        let operation = &mut runtime.operations.borrow_mut()[self.number];
        let result = operation.result.take();
        if result.is_some() {
            operation.result = operation.more_results.pop_front();
        } else {
            operation.waiting = runtime.current.get();
        }
        result
    }

    /// Whether every result has been taken, and no other will come.
    pub fn is_over(&self) -> bool {
        let operation = &here().operations.borrow()[self.number];
        operation.finished && operation.result.is_none()
    }

    /// Whether `next` has something to return.
    pub fn has_result(&self) -> bool {
        here().operations.borrow()[self.number].result.is_some()
    }

    /// Whether the other side has ended the connection, whatever else has come before. Otherwise the current task is called when something
    /// comes.
    pub fn has_ended(&self) -> bool {
        let runtime = here();
        let operation = &mut runtime.operations.borrow_mut()[self.number];
        let last = operation.more_results.back().copied().or(operation.result);
        let has_ended =
            operation.finished && last.is_some_and(|(result, _)| result <= 0 && !matches!(-result, libc::ENOBUFS | libc::ECANCELED));
        if !has_ended {
            operation.waiting = runtime.current.get();
        }
        has_ended
    }

    /// Has the kernel stop. What has come until then can still be taken, up to the moment when it is over.
    pub fn stop(&self) {
        let runtime = here();
        let operation = &mut runtime.operations.borrow_mut()[self.number];
        if !operation.finished && !mem::replace(&mut operation.stopping, true) {
            runtime.cancel(self.number);
        }
    }

    /// The request that a finished operation has sent.
    pub fn take_back(self) -> Part {
        let operation = &mut here().operations.borrow_mut()[self.number];
        if !operation.finished {
            return Part::EMPTY;
        }
        match mem::replace(&mut operation.keep, Keep::Nothing) {
            Keep::Request(part) | Keep::File(part, _) => part,
            _ => Part::EMPTY,
        }
    }

    /// The memory that a finished operation has written this much into.
    pub fn take_text(self, length: usize) -> Text {
        let operation = &mut here().operations.borrow_mut()[self.number];
        if !operation.finished {
            return Text::new();
        }
        let Keep::Room(mut text, _) = mem::replace(&mut operation.keep, Keep::Nothing) else { return Text::new() };
        if length <= text.capacity() {
            // SAFETY: the kernel has written these bytes.
            unsafe { text.set_len(length) };
        }
        text
    }

    /// The message that a finished operation has sent, for the next one.
    pub fn take_message(self) -> Option<Box<Message>> {
        let operation = &mut here().operations.borrow_mut()[self.number];
        if !operation.finished {
            return None;
        }
        if let Keep::Message(message) = mem::replace(&mut operation.keep, Keep::Nothing) { Some(message) } else { None }
    }

    /// Has a task called when a result comes.
    pub fn call(&self, task: u32) {
        here().operations.borrow_mut()[self.number].waiting = task;
    }

    /// Waits for the only result of an operation.
    pub async fn once(self) -> io::Result<(u32, u32)> {
        poll_fn(|_| match self.next() {
            Some((result @ 0.., flags)) => Poll::Ready(Ok((result as u32, flags))),
            Some((error, _)) => Poll::Ready(Err(io::Error::from_raw_os_error(-error))),
            None if here().is_late() => Poll::Ready(Err(ErrorKind::TimedOut.into())),
            None => Poll::Pending,
        })
        .await
    }
}

impl Drop for Asked {
    fn drop(&mut self) {
        let runtime = here();
        let mut operations = runtime.operations.borrow_mut();
        let operation = &mut operations[self.number];
        let (accepts, first) = (operation.accepts, operation.result.take());
        let more = mem::take(&mut operation.more_results);
        // What it has kept may need the runtime when it goes.
        let kept = if operation.finished {
            let kept = mem::replace(&mut operation.keep, Keep::Nothing);
            operations.clear(self.number);
            kept
        } else {
            operation.forgotten = true;
            runtime.cancel(self.number);
            Keep::Nothing
        };
        drop(operations);
        drop(kept);
        first.into_iter().chain(more).for_each(|(result, flags)| runtime.waste(accepts, result, flags));
    }
}

/// Something that any worker can call the task for that has made it.
pub struct Call(Arc<AtomicBool>);

/// A call, and what makes it.
pub fn call() -> (Call, impl FnOnce() + Send + 'static) {
    let has_come = Arc::new(AtomicBool::new(false));
    let (ring, task, flag) = (here().ring, here().current(), has_come.clone());
    let make = move || {
        flag.store(true, Release);
        // Whoever is no worker cannot wake anybody. Those who wait look again when their time is up.
        match HERE.get() {
            Some(runtime) if runtime.ring == ring => runtime.wake(task),
            Some(runtime) => runtime.tell(ring, WAKE, task as i32),
            None => {}
        }
    };
    (Call(has_come), make)
}

impl Call {
    /// Waits for it, as long as the task may wait.
    pub async fn wait(&self) -> io::Result<()> {
        poll_fn(|_| match self.0.load(Acquire) {
            true => Poll::Ready(Ok(())),
            false if here().is_late() => Poll::Ready(Err(ErrorKind::TimedOut.into())),
            false => Poll::Pending,
        })
        .await
    }
}

/// Takes over the buffer that came with a result.
pub fn received(result: i32, flags: u32) -> Part {
    match cqueue::buffer_select(flags) {
        Some(id) if result > 0 => {
            // SAFETY: the kernel has just said so, and results are taken once.
            let lent: Lent = unsafe { here().buffers.borrow().lent(id, result as usize) };
            Part::lent(lent, result as usize)
        }
        Some(id) => {
            here().give_back(id);
            Part::EMPTY
        }
        None => Part::EMPTY,
    }
}

/// Waits this long, exactly.
pub async fn sleep(time: Duration) {
    let time = Box::new(types::Timespec::from(time));
    // It ends with an error that says that the time has passed.
    let _ = here().ask(Ask::Pass(&raw const *time), Keep::Time(time)).once().await;
}

/// Lets the other tasks run first, and the kernel do what they ask of it.
pub async fn give_way() {
    let mut waited = false;
    poll_fn(|_| {
        if mem::replace(&mut waited, true) {
            return Poll::Ready(());
        }
        here().later.borrow_mut().push(here().current());
        Poll::Pending
    })
    .await;
}

/// Goes on once everything that the kernel has told by now has reached those it is for. It tells of many things at once, and a task may go on
/// with one of them before the others are looked at.
pub async fn all_heard() {
    poll_fn(|_| {
        if !here().has_more.get() {
            return Poll::Ready(());
        }
        here().wake(here().current());
        Poll::Pending
    })
    .await;
}

/// Lets tasks wait for something that another task does.
#[derive(Default)]
pub struct Bell(Cell<Option<u32>>);

impl Bell {
    /// Calls the task that waits.
    pub fn ring(&self) {
        if let Some(task) = self.0.take() {
            here().wake(task);
        }
    }

    /// Has the current task called at the next ring.
    pub fn listen(&self) {
        self.0.set(Some(here().current()));
    }

    /// Waits for the next ring, as long as the task may wait.
    pub async fn next(&self) -> io::Result<()> {
        let mut has_waited = false;
        poll_fn(|_| {
            // The end of that time calls the task too, and is no ring.
            if here().is_late() {
                return Poll::Ready(Err(ErrorKind::TimedOut.into()));
            }
            if mem::replace(&mut has_waited, true) {
                return Poll::Ready(Ok(()));
            }
            self.listen();
            Poll::Pending
        })
        .await
    }

    /// Waits until this returns something. It is asked again after each ring.
    pub async fn wait<T>(&self, mut look: impl FnMut() -> Option<T>) -> io::Result<T> {
        poll_fn(|_| match look() {
            Some(found) => Poll::Ready(Ok(found)),
            None if here().is_late() => Poll::Ready(Err(ErrorKind::TimedOut.into())),
            None => {
                self.listen();
                Poll::Pending
            }
        })
        .await
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::socket::Socket;
    use std::{
        io::Write,
        net::TcpListener,
        os::{
            fd::{AsRawFd, IntoRawFd},
            unix::net::UnixStream,
        },
        pin::pin,
        sync::mpsc,
        thread,
    };

    /// Has a worker of its own do this, first with a ring and then without, and returns what it says.
    pub fn in_both<T: Send + 'static, F: Future<Output = T> + 'static>(what: fn() -> F) -> [T; 2] {
        [true, false].map(|has_ring| {
            let (say, heard) = mpsc::channel();
            let start = move || {
                here().spawn(async move { say.send(what().await).unwrap() });
                Ok(())
            };
            // It runs until the process ends.
            thread::spawn(move || if has_ring { run(|_, _, _| (), start) } else { run_with_epoll(|_, _, _| (), start) });
            heard.recv_timeout(Duration::from_secs(60)).expect("nothing was said in time")
        })
    }

    pub fn task_count() -> usize {
        here().tasks.borrow().numbers().count()
    }

    fn pair() -> (UnixStream, Socket) {
        let (other, own) = UnixStream::pair().unwrap();
        own.set_nonblocking(true).unwrap();
        (other, Socket::accepted(own.into_raw_fd()))
    }

    #[test]
    fn a_connection_that_waits_holds_no_buffer() {
        async fn answer_all() -> bool {
            let before = here().buffers.borrow().made(Kind::Short);
            let mut pairs: Vec<_> = (0..5 * before).map(|_| pair()).collect();
            for (other, own) in &mut pairs {
                other.write_all(b"What?").unwrap();
                let part = own.receive().await.unwrap();
                assert!(part.is_lent());
                own.send(part, false).await.unwrap();
                while own.is_sending() {
                    give_way().await;
                }
            }
            here().buffers.borrow().made(Kind::Short) == before
        }
        assert_eq!(in_both(answer_all), [true; 2]);
    }

    /// More results at once than the kernel can lay down. The last ones wait with it and must neither be missed by those who ask for all that it
    /// has told, nor lose their bytes when the worker rests in the same round.
    #[test]
    fn results_that_found_no_place_come_whole() {
        async fn answers() -> usize {
            let (mut other, own) = UnixStream::pair().unwrap();
            // One for each place. They take no buffer.
            let first: Vec<_> = (0..RESULTS).map(|_| own.try_clone().unwrap()).collect();
            let to_read = |own: &UnixStream| Ask::Ready { descriptor: own.as_raw_fd(), events: libc::POLLIN };
            let asked: Vec<_> = first.iter().map(|own| here().ask(to_read(own), Keep::Nothing)).collect();
            let mut last: Vec<_> = (0..8).map(|_| pair()).collect();
            last.iter().for_each(|(_, own)| own.receive_later());
            // The kernel takes only so many requests with one call, and has to know of all before the first byte comes.
            while !here().queue.borrow().is_empty() {
                give_way().await;
            }
            other.write_all(b"All").unwrap();
            last.iter_mut().for_each(|(other, _)| other.write_all(b"What?").unwrap());
            memory::wake();
            here().rest_soon();
            for asked in asked {
                asked.once().await.unwrap();
            }
            all_heard().await;
            let has_come = |own: &Socket| matches!(own.poll_receive(), Poll::Ready(Ok(part)) if part[..] == b"What?"[..]);
            poll_fn(|_| Poll::Ready(last.iter().filter(|(_, own)| has_come(own)).count())).await
        }
        assert_eq!(in_both(answers), [8; 2]);
    }

    #[test]
    fn many_handshakes_at_once_do_not_wait_for_a_round_each() {
        const MANY: usize = 10 * FEW_HEAVY;
        async fn begin_all() -> (bool, usize, usize) {
            let (begun, is_in_order) = (Rc::new(Cell::new(0)), Rc::new(Cell::new(true)));
            for number in 0..MANY {
                let (begun, is_in_order) = (begun.clone(), is_in_order.clone());
                here().spawn(async move {
                    Turn::to_begin_heavy().await;
                    is_in_order.set(is_in_order.get() && begun.replace(number + 1) == number);
                });
            }
            let (mut before, mut most, mut most_of_few) = (0, 0, 0);
            while before < MANY {
                give_way().await;
                let most = if MANY - before > FEW_HEAVY { &mut most } else { &mut most_of_few };
                *most = (*most).max(begun.get() - before);
                before = begun.get();
            }
            (is_in_order.get(), most, most_of_few)
        }
        assert_eq!(in_both(begin_all), [(true, 10, 1); 2]);
    }

    #[test]
    fn a_short_head_goes_before_long_ones() {
        async fn begin_all() -> (usize, usize) {
            const MANY: usize = 40;
            let begun = Rc::new(Cell::new(0));
            for _ in 0..MANY {
                let begun = begun.clone();
                here().spawn(async move {
                    Turn::to_begin_long().await;
                    thread::sleep(Duration::from_millis(2));
                    begun.set(begun.get() + 1);
                });
            }
            give_way().await;
            Turn::to_begin().await;
            let before = begun.get();
            while begun.get() < MANY {
                give_way().await;
            }
            (before, begun.get())
        }
        for (before, all) in in_both(begin_all) {
            assert!(before < 5 && all == 40, "{before} of {all}");
        }
    }

    #[test]
    fn what_comes_in_is_heard_while_another_task_goes_on_and_on() {
        async fn listen() -> usize {
            let (mut other, own) = pair();
            let is_heard = Rc::new(Cell::new(false));
            let heard = is_heard.clone();
            here().spawn(async move {
                own.receive().await.unwrap();
                heard.set(true);
            });
            give_way().await;
            give_way().await;
            other.write_all(b"Hello").unwrap();
            let mut rounds = 0;
            while !is_heard.get() && rounds < 200 {
                // The kernel gets something to do in each round, as when a long answer is compressed and sent.
                here().spawn(sleep(Duration::from_secs(60)));
                give_way().await;
                rounds += 1;
            }
            rounds
        }
        for rounds in in_both(listen) {
            assert!(rounds < 10, "{rounds}");
        }
    }

    #[test]
    fn what_comes_in_is_heard_between_long_heads() {
        async fn begin_all() -> usize {
            let (begun, (other, own)) = (Rc::new(Cell::new(0)), pair());
            let other = Rc::new(RefCell::new(other));
            for _ in 0..100 {
                let (begun, other) = (begun.clone(), other.clone());
                here().spawn(async move {
                    Turn::to_begin_long().await;
                    thread::sleep(Duration::from_millis(2));
                    begun.set(begun.get() + 1);
                    // Not from another thread: on a busy machine that could begin much later.
                    if begun.get() == 10 {
                        other.borrow_mut().write_all(b"What?").unwrap();
                    }
                });
            }
            own.receive().await.unwrap();
            begun.get()
        }
        for before in in_both(begin_all) {
            assert!((10..15).contains(&before), "{before} of 100");
        }
    }

    #[test]
    fn a_wait_for_a_ring_has_an_end() {
        async fn wait() -> (bool, bool) {
            let bell = Rc::new(Bell::default());
            here().limit(Duration::from_millis(20));
            let is_late = bell.next().await.is_err_and(|e| e.kind() == ErrorKind::TimedOut);
            here().limit(Duration::from_secs(20));
            let own = bell.clone();
            here().spawn(async move { own.ring() });
            (is_late, bell.next().await.is_ok())
        }
        assert_eq!(in_both(wait), [(true, true); 2]);
    }

    #[test]
    fn many_can_wait_for_the_same_moment() {
        const MANY: u32 = 60;
        async fn wait() -> (Vec<u32>, bool) {
            let said = Rc::new(RefCell::new(Vec::new()));
            let mut others = Vec::new();
            for n in 0..MANY {
                let ((mut other, own), said) = (pair(), said.clone());
                here().spawn(async move {
                    // First a time that is far away, then one that comes soon, so each of them changes its place. Every third one hears
                    // something before that, and leaves from the middle of the others.
                    here().limit(Duration::from_secs(20));
                    here().limit(Duration::from_millis(u64::from(n % 4) * TICK));
                    if own.receive().await.is_err() {
                        here().limit(Duration::from_millis(u64::from(n % 2) * TICK));
                        assert!(own.receive().await.is_err());
                        said.borrow_mut().push(n);
                    }
                });
                if n % 3 == 0 {
                    other.write_all(b"Here").unwrap();
                }
                others.push(other);
            }
            sleep(Duration::from_millis(8 * TICK)).await;
            let mut said = said.take();
            said.sort_unstable();
            let (wheel, mut tasks) = (here().wheel.borrow(), here().tasks.borrow_mut());
            let is_whole = wheel.slots.iter().all(|&first| {
                let (mut before, mut number) = (NOBODY, first);
                while let Some(task) = tasks.get_mut(number) {
                    if task.before != before || task.looked == NEVER {
                        return false;
                    }
                    (before, number) = (number, task.after);
                }
                number == NOBODY
            });
            (said, is_whole)
        }
        let late: Vec<u32> = (0..MANY).filter(|n| n % 3 != 0).collect();
        assert_eq!(in_both(wait), [(late.clone(), true), (late, true)]);
    }

    #[test]
    fn a_worker_that_rests_gives_back_its_memory() {
        async fn rest() -> [bool; 6] {
            let receive = async || {
                let (mut other, own) = pair();
                other.write_all(b"What?").unwrap();
                own.receive().await.unwrap()
            };
            let holds = || here().buffers.borrow().pages() > 0;
            let begin = async || {
                for _ in 0..2 {
                    memory::wake();
                    here().rest_soon();
                }
                assert_eq!(here().pending_rests.get(), 2);
                give_way().await;
                assert_eq!(here().pending_rests.get(), 0);
            };
            let part = receive().await;
            assert!(part.is_lent());
            keep_text(b"Something".to_vec());
            let held = holds();
            // As long as somebody has a buffer, all of its kind stay.
            begin().await;
            let (still_held, is_whole) = (holds(), *part == *b"What?");
            let is_empty = here().texts.borrow().is_empty();
            drop(part);
            begin().await;
            let is_free = !holds();
            [held, still_held, is_whole, is_empty, is_free, *receive().await == *b"What?"]
        }
        assert_eq!(in_both(rest), [[true; 6]; 2]);
    }

    #[test]
    fn nothing_that_has_come_is_overlooked() {
        async fn hear() -> [bool; 9] {
            let pause = || sleep(Duration::from_millis(5));
            let say = async |to: &Socket, what: &'static [u8]| to.send(Text::from(what.to_vec()).into(), false).await.unwrap();
            // The kernel takes its time when the machine is busy.
            let is_disturbed = async |own: &Socket| {
                for _ in 0..2000 {
                    if own.is_disturbed() {
                        return true;
                    }
                    pause().await;
                }
                false
            };
            // The end comes together with the last bytes.
            let (other, own) = Socket::pair().unwrap();
            own.receive_later();
            say(&other, b"One").await;
            drop(other);
            pause().await;
            let is_first = *own.receive().await.unwrap() == *b"One";
            own.receive_later();
            let ends = [is_disturbed(&own).await, own.receive().await.unwrap().is_empty()];
            // Something comes while nobody waits for it.
            let (other, own) = Socket::pair().unwrap();
            say(&other, b"One").await;
            let is_next = *own.receive().await.unwrap() == *b"One";
            say(&other, b"Two").await;
            pause().await;
            own.receive_later();
            let is_heard = is_disturbed(&own).await && *own.receive().await.unwrap() == *b"Two";
            // More than one turn takes, and then nothing any more, not even the end.
            let (mut other, own) = pair();
            let mut first = pin!(own.receive());
            let is_early = poll_fn(|context| Poll::Ready(first.as_mut().poll(context).is_ready())).await;
            pause().await;
            other.write_all(&[7; 60_000]).unwrap();
            let mut count = first.await.unwrap().len();
            while count < 60_000 {
                count += own.receive().await.unwrap().len();
            }
            // Whoever only wants to know whether something is there learns it as often as they ask.
            let (mut other, own) = UnixStream::pair().unwrap();
            other.write_all(b"One").unwrap();
            let mut is_there = [false; 2];
            for is_there in &mut is_there {
                let ask = Ask::Ready { descriptor: own.as_raw_fd(), events: libc::POLLIN };
                *is_there = here().ask(ask, Keep::Nothing).once().await.is_ok();
                pause().await;
            }
            [is_first, ends[0], ends[1], is_next, is_heard, !is_early, count == 60_000, is_there[0], is_there[1]]
        }
        assert_eq!(in_both(hear), [[true; 9]; 2]);
    }

    #[test]
    fn the_number_of_a_closed_listener_can_be_used_again() {
        async fn use_again() -> usize {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let asked = here().ask(Ask::Accept(listener.as_raw_fd()), Keep::Nothing);
            sleep(Duration::from_millis(5)).await;
            asked.stop();
            // Another test can have knocked here, looking for a port where nobody listens.
            let mut last = 0;
            while last >= 0 {
                last = poll_fn(|_| asked.next().map_or(Poll::Pending, Poll::Ready)).await.0;
            }
            assert_eq!(last, -libc::ECANCELED);
            drop(asked);
            let (mut other, own) = UnixStream::pair().unwrap();
            own.set_nonblocking(true).unwrap();
            // This closes the listener and gives its number away.
            // SAFETY: both are open, and nobody else has the listener.
            let number = unsafe { libc::dup2(own.as_raw_fd(), listener.into_raw_fd()) };
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(20));
                other.write_all(b"What?").unwrap();
                other
            });
            Socket::accepted(number).receive().await.unwrap().len()
        }
        assert_eq!(in_both(use_again), [5; 2]);
    }

    /// A program that is being started has all descriptors for a moment, so what is closed here is not gone yet.
    #[test]
    fn the_number_of_a_connection_that_somebody_else_still_holds_can_be_used_again() {
        fn write_soon(mut other: UnixStream) -> thread::JoinHandle<UnixStream> {
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(20));
                other.write_all(b"What?").unwrap();
                other
            })
        }
        async fn use_again() -> usize {
            let (other, held) = UnixStream::pair().unwrap();
            held.set_nonblocking(true).unwrap();
            let number = crate::net::far_copy(&held, 1);
            let first = Socket::accepted(number);
            let writer = write_soon(other);
            first.receive().await.unwrap();
            drop(first);
            // SAFETY: the call takes no pointer.
            while unsafe { libc::fcntl(number, libc::F_GETFD) } >= 0 {
                sleep(Duration::from_millis(5)).await;
            }
            // Something comes for the one who is gone, while the next one has the number.
            writer.join().unwrap().write_all(b"Hello?").unwrap();
            let (other, own) = UnixStream::pair().unwrap();
            own.set_nonblocking(true).unwrap();
            // SAFETY: nobody uses this number now.
            assert_eq!(unsafe { libc::dup2(own.as_raw_fd(), number) }, number);
            sleep(Duration::from_millis(5)).await;
            let writer = write_soon(other);
            let length = Socket::accepted(number).receive().await.unwrap().len();
            drop((writer.join(), held));
            length
        }
        assert_eq!(in_both(use_again), [5; 2]);
    }

    #[test]
    fn receives_when_all_buffers_are_in_use() {
        async fn keep_all() -> (bool, bool, bool) {
            const LENGTH: usize = 6 << 20;
            let (mut other, own) = pair();
            let bytes: Vec<u8> = (0..LENGTH as u32 / 4).flat_map(u32::to_le_bytes).collect();
            let sent = bytes.clone();
            thread::spawn(move || {
                other.write_all(&sent).unwrap();
                other
            });
            let (mut parts, mut came) = (Vec::new(), 0);
            while came < LENGTH {
                parts.push(own.receive().await.unwrap());
                came += parts.last().map_or(0, |part| part.len());
            }
            let had_own_memory = parts.iter().any(|part| !part.is_lent());
            let is_whole = parts.iter().flat_map(|part| part.iter()).eq(&bytes);
            drop(parts);
            let (mut other, own) = pair();
            other.write_all(b"What?").unwrap();
            (had_own_memory, is_whole, own.receive().await.unwrap().is_lent())
        }
        assert_eq!(in_both(keep_all), [(true, true, true); 2]);
    }
}
