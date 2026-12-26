//! One thread with a ring of its own, and the connections it serves.
use crate::{
    buffers::{Buffers, Kind, ROOM},
    files::{self, Answer, Files},
    http::{self, Body, Head},
    net::{self, Pipe},
};
use firewall::engine::{self, Firewall, Inspection, Verdict};
use io_uring::{IoUring, cqueue, opcode, squeue, types};
use std::{
    io::{self, ErrorKind, Write},
    mem,
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    ops::{Index, IndexMut},
    os::fd::{AsRawFd, FromRawFd, IntoRawFd, RawFd},
    ptr, slice,
    sync::atomic::{AtomicI32, AtomicUsize, Ordering::Relaxed},
    time::{SystemTime, UNIX_EPOCH},
};

/// The head of a request may be this long.
const REQUEST_HEAD: usize = 8 * 1024;
/// The head of an answer may be this long.
const ANSWER_HEAD: usize = 64 * 1024;
/// A file up to this size is copied behind its head and leaves with it. A larger one is sent from where it lies.
const SMALL: usize = 16 * 1024;
/// A longer body goes through a pipe, unless no more than half as much of it is missing.
const LARGE: u64 = 20 * 1024;
/// How much of a body moves before the others get their turn.
const TURN: usize = 1024 * 1024;
/// How many pipes, and how many pieces of memory for texts, are kept for later.
const KEPT: usize = 64;

// What a completion is about. The number of the connection fills the rest of its tag.
const ACCEPTED: u64 = 0;
const ACCEPT_AGAIN: u64 = 1;
const PLACED: u64 = 2;
const NOT_PLACED: u64 = 3;
const CLIENT_READ: u64 = 4;
const CLIENT_SENT: u64 = 5;
const CLIENT_READY: u64 = 6;
const LINK_CONNECTED: u64 = 7;
const LINK_SENT: u64 = 8;
const LINK_READ: u64 = 9;
const LINK_READY: u64 = 10;
const IGNORE: u64 = 11;

/// `IORING_RECVSEND_POLL_FIRST`: nothing can be there yet, so wait without looking.
const WAIT_FIRST: u16 = 1;

/// Who answers the requests that pass.
pub enum Origin {
    Application(libc::sockaddr_in),
    Files(Box<Files>),
}

/// What all workers use.
pub struct Shared {
    pub origin: Origin,
    pub firewall: Option<Firewall>,
    /// One for each worker.
    pub loads: Vec<Load>,
}

/// What the other workers see of a worker.
#[repr(align(64))]
pub struct Load {
    clients: AtomicUsize,
    ring: AtomicI32,
}

impl Default for Load {
    fn default() -> Self {
        Self { clients: AtomicUsize::new(0), ring: AtomicI32::new(-1) }
    }
}

/// Things that keep their number until they are removed.
struct Slab<T> {
    items: Vec<Option<T>>,
    free: Vec<usize>,
}

impl<T> Slab<T> {
    fn insert(&mut self, item: T) -> usize {
        if let Some(i) = self.free.pop() {
            self.items[i] = Some(item);
            return i;
        }
        self.items.push(Some(item));
        self.items.len() - 1
    }

    fn remove(&mut self, i: usize) -> Option<T> {
        let item = self.items[i].take()?;
        self.free.push(i);
        Some(item)
    }

    fn get_mut(&mut self, i: usize) -> Option<&mut T> {
        self.items.get_mut(i)?.as_mut()
    }
}

impl<T> Default for Slab<T> {
    fn default() -> Self {
        Self { items: Vec::new(), free: Vec::new() }
    }
}

impl<T> Index<usize> for Slab<T> {
    type Output = T;

    fn index(&self, i: usize) -> &T {
        self.items[i].as_ref().unwrap()
    }
}

impl<T> IndexMut<usize> for Slab<T> {
    fn index_mut(&mut self, i: usize) -> &mut T {
        self.items[i].as_mut().unwrap()
    }
}

struct Client {
    socket: TcpStream,
    address: SocketAddr,
    /// Operations the kernel has not finished.
    pending: u32,
    receiving: bool,
    sending: bool,
    /// It found no buffer.
    starving: bool,
    /// The kernel was asked to receive no more for now.
    pausing: bool,
    /// The client sends nothing more.
    ended: bool,
    closing: bool,
    /// What came in and was not read as a request yet.
    held: Vec<u8>,
    /// A request is being answered.
    busy: bool,
    keep_alive: bool,
    is_head: bool,
    is_safe: bool,
    /// The connection to the application that carries the request.
    link: Option<usize>,
    /// What the firewall knows about the request.
    inspection: Option<Box<Inspection>>,
    /// What is being sent lies in one of these.
    text: Vec<u8>,
    lent: Option<u16>,
    /// The rest of a file.
    rest: &'static [u8],
}

/// A connection to the application.
struct Link {
    socket: TcpStream,
    /// Operations the kernel has not finished.
    receiving: bool,
    sending: bool,
    waiting: bool,
    /// It found no buffer.
    starving: bool,
    /// It has not carried a request before.
    fresh: bool,
    client: Option<usize>,
    /// Kept as long as it may have to be sent again.
    request: Vec<u8>,
    /// The start of a head that did not come in one piece.
    head: Vec<u8>,
    head_done: bool,
    /// How much of the body has not come yet. `None`: it lasts until the application closes.
    left: Option<u64>,
    /// It may carry another request after this one.
    reusable: bool,
    /// More has come than was received so far.
    more: bool,
    /// The buffer that the start of the next answer goes into, if it is like the last one.
    kind: Kind,
    /// Where it stands among the idle ones.
    place: usize,
    /// Carries a large body.
    pipe: Option<Pipe>,
    piped: usize,
}

impl Link {
    /// Counts what came of the body. Returns how much of it belongs to this answer.
    fn count(&mut self, came: usize) -> usize {
        let Some(left) = self.left else { return came };
        let take = left.min(came as u64);
        self.left = Some(left - take);
        self.reusable &= take == came as u64;
        take as usize
    }
}

struct Worker {
    number: usize,
    shared: &'static Shared,
    listener: TcpListener,
    address: SocketAddr,
    /// What the kernel is asked for with the next call.
    queue: Vec<squeue::Entry>,
    buffers: Buffers,
    /// Those that found no buffer, for each kind.
    starving: [Vec<(u64, usize)>; 2],
    clients: Slab<Client>,
    /// Clients to be removed after the completion at hand.
    gone: Vec<usize>,
    links: Slab<Link>,
    /// Connections to the application that wait for a request.
    idle: Vec<usize>,
    pipes: Vec<Pipe>,
    /// Memory for texts to send.
    spare: Vec<Vec<u8>>,
    scratch: Vec<u8>,
    /// The second that `date` was written for.
    second: u64,
    date: String,
    pause: types::Timespec,
    watch: engine::Worker,
    #[expect(clippy::vec_box, reason = "each of them moves twice for every request")]
    inspections: Vec<Box<Inspection>>,
}

/// Serves clients until something fails that cannot be mended. Calls `ready` when it has all it needs.
pub fn run(number: usize, listener: TcpListener, shared: &'static Shared, ready: impl FnOnce()) -> io::Result<()> {
    let mut builder = IoUring::builder();
    builder.setup_single_issuer().setup_defer_taskrun().setup_submit_all().setup_cqsize(2048);
    let mut ring: IoUring = builder.build(256)?;
    let own = ring.as_raw_fd();
    let (mut submitter, mut submissions, mut completions) = ring.split();
    // Saves the kernel a look at the table of descriptors with every call. It works without.
    let _ = submitter.register_ring_fd();
    let mut worker = Worker {
        number,
        shared,
        address: listener.local_addr()?,
        listener,
        queue: Vec::new(),
        buffers: Buffers::new(&submitter)?,
        starving: Default::default(),
        clients: Slab::default(),
        gone: Vec::new(),
        links: Slab::default(),
        idle: Vec::new(),
        pipes: Vec::new(),
        spare: Vec::new(),
        scratch: Vec::new(),
        second: 0,
        date: String::new(),
        pause: types::Timespec::new().nsec(10_000_000),
        watch: shared.firewall.as_ref().map_or_else(engine::Worker::default, Firewall::worker),
        inspections: Vec::new(),
    };
    worker.accept();
    shared.loads[number].ring.store(own, Relaxed);
    ready();
    loop {
        let now = worker.queue.len().min(submissions.capacity() - submissions.len());
        // SAFETY: what the entries point to is kept until they are finished.
        unsafe { submissions.push_multiple(&worker.queue[..now]) }.map_err(io::Error::other)?;
        submissions.sync();
        worker.queue.drain(..now);
        let wanted = usize::from(worker.queue.is_empty());
        match submitter.submit_and_wait(wanted) {
            Err(e) if ![libc::EINTR, libc::EBUSY, libc::EAGAIN].contains(&e.raw_os_error().unwrap_or(0)) => return Err(e),
            _ => {}
        }
        submissions.sync();
        completions.sync();
        for event in &mut completions {
            worker.complete(event.user_data(), event.result(), event.flags());
        }
        worker.feed();
    }
}

fn tag(about: u64, i: usize) -> u64 {
    about << 56 | i as u64
}

impl Worker {
    fn push(&mut self, entry: squeue::Entry, about: u64, i: usize) {
        self.queue.push(entry.user_data(tag(about, i)));
    }

    fn complete(&mut self, tag: u64, result: i32, flags: u32) {
        let i = tag as u32 as usize;
        match tag >> 56 {
            ACCEPTED => self.accepted(result, flags),
            ACCEPT_AGAIN => self.accept(),
            PLACED => self.begin(result),
            NOT_PLACED => {
                self.shared.loads[(tag >> 32) as usize & 0xff_ffff].clients.fetch_sub(1, Relaxed);
                self.shared.loads[self.number].clients.fetch_add(1, Relaxed);
                self.begin(i as RawFd);
            }
            CLIENT_READ => self.client_read(i, result, flags),
            CLIENT_SENT => self.client_sent(i, result),
            CLIENT_READY => self.client_ready(i),
            LINK_CONNECTED => self.link_connected(i, result),
            LINK_SENT => self.link_sent(i),
            LINK_READ => self.link_read(i, result, flags),
            LINK_READY => self.link_ready(i),
            _ => {}
        }
        while let Some(i) = self.gone.pop() {
            let Some(c) = self.clients.remove(i) else { continue };
            self.shared.loads[self.number].clients.fetch_sub(1, Relaxed);
            self.keep_text(c.text);
            self.close_socket(c.socket);
        }
    }

    // New connections.

    fn accept(&mut self) {
        let e = opcode::AcceptMulti::new(types::Fd(self.listener.as_raw_fd())).flags(libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK);
        self.push(e.build(), ACCEPTED, 0);
    }

    fn accepted(&mut self, result: i32, flags: u32) {
        if result >= 0 {
            let place = self.place();
            let load = &self.shared.loads[place];
            load.clients.fetch_add(1, Relaxed);
            if place == self.number {
                self.begin(result);
            } else {
                let ring = types::Fd(load.ring.load(Relaxed));
                let e = opcode::MsgRingData::new(ring, result, tag(PLACED, 0), None).build().flags(squeue::Flags::SKIP_SUCCESS);
                self.push(e, NOT_PLACED, place << 32 | result as usize);
            }
        }
        if cqueue::more(flags) {
        } else if result >= 0 {
            self.accept();
        } else {
            // Mostly there are too many open files. Trying again at once would only spin.
            self.push(opcode::Timeout::new(&raw const self.pause).build(), ACCEPT_AGAIN, 0);
        }
    }

    /// Chooses who serves a new client. The kernel spreads few connections unevenly, and the slowest answers come from the worker
    /// with the most.
    fn place(&self) -> usize {
        let loads = &self.shared.loads;
        let clients = |n: usize| loads[n].clients.load(Relaxed);
        let own = clients(self.number);
        if own == 0 {
            return self.number;
        }
        // Looking at a few of the others is nearly as good as looking at all of them, and costs less.
        let others = (0..4.min(loads.len() - 1)).map(|n| (self.number + 1 + (own + n) % (loads.len() - 1)) % loads.len());
        let least = others.filter(|&n| loads[n].ring.load(Relaxed) >= 0).min_by_key(|&n| clients(n));
        least.filter(|&n| own > clients(n) + own / 8).unwrap_or(self.number)
    }

    /// Starts to serve a client.
    fn begin(&mut self, descriptor: RawFd) {
        // SAFETY: an accepted connection that nobody else has.
        let socket = unsafe { TcpStream::from_raw_fd(descriptor) };
        let Ok(address) = socket.peer_addr() else {
            // It has left again.
            self.shared.loads[self.number].clients.fetch_sub(1, Relaxed);
            return;
        };
        let i = self.clients.insert(Client {
            socket,
            address,
            pending: 0,
            receiving: false,
            sending: false,
            starving: false,
            pausing: false,
            ended: false,
            closing: false,
            held: Vec::new(),
            busy: false,
            keep_alive: true,
            is_head: false,
            is_safe: false,
            link: None,
            inspection: None,
            text: Vec::new(),
            lent: None,
            rest: &[],
        });
        self.receive(i);
    }

    // Buffers.

    /// Lets those that found no buffer ask again. Their number is how many were missing.
    fn feed(&mut self) {
        for kind in Kind::ALL {
            let missing = self.starving[kind as usize].len();
            if missing == 0 || !self.buffers.grow(kind, missing) {
                continue;
            }
            for (about, i) in mem::take(&mut self.starving[kind as usize]) {
                // Meanwhile another connection may have got the number.
                if about == CLIENT_READ {
                    if self.clients.get_mut(i).is_some_and(|c| mem::take(&mut c.starving)) {
                        self.receive(i);
                    }
                } else if self.links.get_mut(i).is_some_and(|link| mem::take(&mut link.starving)) {
                    self.receive_answer(i);
                }
            }
        }
    }

    fn keep_text(&mut self, text: Vec<u8>) {
        if (1..=2 * SMALL).contains(&text.capacity()) && self.spare.len() < KEPT {
            self.spare.push(text);
        }
    }

    // The client.

    /// Lets the kernel receive what the client sends, unless it does or should not.
    fn receive(&mut self, i: usize) {
        let Some(c) = self.clients.get_mut(i) else { return };
        if c.receiving || c.ended || c.closing || c.held.len() >= REQUEST_HEAD {
            return;
        }
        c.receiving = true;
        c.pending += 1;
        let e = opcode::RecvMulti::new(types::Fd(c.socket.as_raw_fd()), Kind::Short as u16).build();
        self.push(e, CLIENT_READ, i);
    }

    fn client_read(&mut self, i: usize, result: i32, flags: u32) {
        let c = &mut self.clients[i];
        if !cqueue::more(flags) {
            (c.receiving, c.pausing) = (false, false);
            c.pending -= 1;
        }
        if c.closing {
            self.close(i);
        } else if result > 0 {
            // SAFETY: the kernel has written this much, and gets the buffer back below.
            let came = unsafe { self.buffers.bytes(cqueue::buffer_select(flags).unwrap(), result as usize) };
            if !c.busy && c.held.is_empty() {
                let used = self.request(i, came);
                self.clients[i].held.extend_from_slice(&came[used..]);
            } else {
                c.held.extend_from_slice(came);
                if !c.busy {
                    self.next_request(i);
                }
            }
        } else if result == 0 {
            c.ended = true;
            if !c.busy {
                self.close(i);
            }
        } else if result == -libc::ENOBUFS {
            c.starving = true;
            return self.starving[Kind::Short as usize].push((CLIENT_READ, i));
        } else if result != -libc::ECANCELED {
            self.close(i);
        }
        if let Some(id) = cqueue::buffer_select(flags) {
            self.buffers.give_back(id);
        }
        // Whoever sends far ahead has to wait.
        let c = &mut self.clients[i];
        if c.held.len() < REQUEST_HEAD || c.closing {
            self.receive(i);
        } else if c.receiving && !mem::replace(&mut c.pausing, true) {
            self.push(opcode::AsyncCancel::new(tag(CLIENT_READ, i)).build(), IGNORE, 0);
        }
    }

    fn next_request(&mut self, i: usize) {
        let mut held = mem::take(&mut self.clients[i].held);
        let used = self.request(i, &held);
        if used < held.len() {
            held.drain(..used);
            self.clients[i].held = held;
        }
    }

    /// Starts to answer the request these bytes begin with. Returns how many of them are done with.
    fn request(&mut self, i: usize, bytes: &[u8]) -> usize {
        let mut fields = http::Fields::new();
        let status = match http::request(bytes, &mut fields) {
            Head::Ok(r) if r.used <= REQUEST_HEAD => {
                self.judge(i, &r);
                return r.used;
            }
            Head::Partial if bytes.len() < REQUEST_HEAD => return 0,
            Head::Bad => 400,
            _ => 431,
        };
        self.refuse(i, status, None);
        bytes.len()
    }

    /// Lets the firewall look at a request, and has it answered.
    fn judge(&mut self, i: usize, r: &http::Request) {
        let c = &mut self.clients[i];
        (c.busy, c.keep_alive, c.is_head, c.is_safe) = (true, r.keep_alive, r.method == b"HEAD", r.is_safe());
        let mut verdict = Verdict::Pass;
        if let Some(f) = &self.shared.firewall {
            let mut t = self.inspections.pop().unwrap_or_default();
            let request = engine::Request {
                method: r.method,
                target: r.target,
                protocol: r.version,
                headers: r.headers,
                client: c.address,
                server: self.address,
            };
            verdict = f.request_head(&mut self.watch, &mut t, &request);
            if verdict == Verdict::Pass {
                verdict = f.request_body(&mut self.watch, &mut t, b"");
            }
            c.inspection = Some(t);
        }
        if verdict != Verdict::Pass {
            return self.follow(i, verdict);
        }
        match &self.shared.origin {
            Origin::Files(files) => self.serve(i, files.answer(r)),
            Origin::Application(_) => {
                let mut text = self.spare.pop().unwrap_or_default();
                r.write(&mut text);
                self.forward(i, text);
            }
        }
    }

    /// Does what the firewall decided.
    fn follow(&mut self, i: usize, verdict: Verdict) {
        match verdict {
            Verdict::Pass => {}
            Verdict::Deny(status) => self.refuse(i, status, None),
            Verdict::Redirect(status, to) => self.refuse(i, status, Some(&to)),
            Verdict::Drop => self.close(i),
        }
    }

    /// Lets the firewall judge the request as a whole, and writes down what it found.
    fn finish_inspection(&mut self, i: usize) {
        let (Some(f), Some(c)) = (&self.shared.firewall, self.clients.get_mut(i)) else { return };
        let Some(mut t) = c.inspection.take() else { return };
        f.finish(&mut self.watch, &mut t);
        let mut log = Vec::new();
        for e in t.events() {
            log.extend_from_slice(format!("firewall: client {}:", c.address.ip()).as_bytes());
            t.write_event(&f.program, e, &mut log);
            log.push(b'\n');
        }
        if let Some(reason) = t.refused() {
            log.extend_from_slice(format!("firewall: client {}: {reason}\n", c.address.ip()).as_bytes());
        }
        if !log.is_empty() {
            // A log that cannot be written must not stop the server.
            let _ = io::stderr().write_all(&log);
        }
        self.inspections.push(t);
    }

    /// Answers without the application, and closes.
    fn refuse(&mut self, i: usize, status: u16, location: Option<&[u8]>) {
        let c = &mut self.clients[i];
        (c.busy, c.keep_alive) = (true, false);
        if let Origin::Files(files) = &self.shared.origin
            && let Some(page) = files.page_for(status)
        {
            return self.serve(i, page);
        }
        let mut text = self.spare.pop().unwrap_or_default();
        http::write_refusal(status, location, &mut text);
        self.send_text(i, text);
    }

    /// Sends an answer from the folder.
    fn serve(&mut self, i: usize, answer: &'static Answer) {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        if now != self.second {
            (self.second, self.date) = (now, files::date(now));
        }
        let mut text = self.spare.pop().unwrap_or_default();
        let c = &mut self.clients[i];
        text.clear();
        text.extend_from_slice(&answer.head);
        http::write_field(b"date", self.date.as_bytes(), &mut text);
        if !c.keep_alive {
            text.extend_from_slice(b"connection: close\r\n");
        }
        text.extend_from_slice(b"\r\n");
        match answer.body.len() {
            _ if c.is_head => {}
            0..=SMALL => text.extend_from_slice(&answer.body),
            _ => c.rest = &answer.body,
        }
        self.send_text(i, text);
    }

    fn send_text(&mut self, i: usize, text: Vec<u8>) {
        let (start, length) = (text.as_ptr(), text.len());
        self.clients[i].text = text;
        self.send(i, start, length);
    }

    fn send(&mut self, i: usize, start: *const u8, length: usize) {
        let c = &mut self.clients[i];
        c.sending = true;
        c.pending += 1;
        let e = opcode::Send::new(types::Fd(c.socket.as_raw_fd()), start, length as u32);
        self.push(e.flags(libc::MSG_NOSIGNAL | libc::MSG_WAITALL).build(), CLIENT_SENT, i);
    }

    fn client_sent(&mut self, i: usize, result: i32) {
        let c = &mut self.clients[i];
        c.sending = false;
        c.pending -= 1;
        if let Some(id) = c.lent.take() {
            self.buffers.give_back(id);
        }
        let c = &mut self.clients[i];
        if result <= 0 || c.closing {
            return self.close(i);
        }
        if !c.rest.is_empty() {
            let rest = mem::take(&mut c.rest);
            return self.send(i, rest.as_ptr(), rest.len());
        }
        let (text, link) = (mem::take(&mut c.text), c.link);
        self.keep_text(text);
        match link {
            None => self.finish(i),
            Some(l) if self.links[l].pipe.is_some() => self.pump(i, l),
            Some(l) => self.receive_answer(l),
        }
    }

    /// The answer has been sent. Goes on with the next request.
    fn finish(&mut self, i: usize) {
        self.finish_inspection(i);
        let c = &mut self.clients[i];
        c.busy = false;
        if !c.keep_alive {
            return self.close(i);
        }
        if !c.held.is_empty() {
            self.next_request(i);
            self.receive(i);
        }
        let c = &self.clients[i];
        if c.ended && !c.busy {
            self.close(i);
        }
    }

    /// Ends a connection. It is removed once the kernel holds nothing of it.
    fn close(&mut self, i: usize) {
        self.finish_inspection(i);
        let c = &mut self.clients[i];
        if c.pending == 0 {
            self.gone.push(i);
        }
        if !mem::replace(&mut c.closing, true) {
            if c.pending > 0 {
                let _ = c.socket.shutdown(Shutdown::Both);
            }
            if let Some(l) = c.link {
                self.part(l);
            }
        }
    }

    fn close_socket(&mut self, socket: TcpStream) {
        self.push(opcode::Close::new(types::Fd(socket.into_raw_fd())).build(), IGNORE, 0);
    }

    // The application.

    /// Sends a request to the application.
    fn forward(&mut self, i: usize, request: Vec<u8>) {
        let Some(l) = self.idle.pop() else { return self.connect(i, request) };
        let link = &mut self.links[l];
        (link.fresh, link.client, link.request) = (false, Some(i), request);
        self.clients[i].link = Some(l);
        self.start(l);
    }

    fn connect(&mut self, i: usize, request: Vec<u8>) {
        let Origin::Application(address) = &self.shared.origin else { return };
        let Ok(socket) = net::unconnected() else { return self.refuse(i, 502, None) };
        let e = opcode::Connect::new(types::Fd(socket.as_raw_fd()), (&raw const *address).cast(), size_of_val(address) as u32);
        let l = self.links.insert(Link {
            socket,
            receiving: false,
            sending: false,
            waiting: true,
            starving: false,
            fresh: true,
            client: Some(i),
            request,
            head: Vec::new(),
            head_done: false,
            left: None,
            reusable: false,
            more: false,
            kind: Kind::Short,
            place: 0,
            pipe: None,
            piped: 0,
        });
        self.clients[i].link = Some(l);
        self.push(e.build(), LINK_CONNECTED, l);
    }

    fn link_connected(&mut self, l: usize, result: i32) {
        let link = &mut self.links[l];
        link.waiting = false;
        match link.client {
            None => self.settle(l),
            Some(_) if result == 0 => self.start(l),
            Some(i) => self.stop_answer(l, i, Verdict::Deny(502)),
        }
    }

    fn start(&mut self, l: usize) {
        let link = &mut self.links[l];
        link.sending = true;
        let e = opcode::Send::new(types::Fd(link.socket.as_raw_fd()), link.request.as_ptr(), link.request.len() as u32);
        self.push(e.flags(libc::MSG_NOSIGNAL | libc::MSG_WAITALL).build(), LINK_SENT, l);
        self.receive_answer(l);
    }

    fn link_sent(&mut self, l: usize) {
        let link = &mut self.links[l];
        link.sending = false;
        if link.client.is_none() {
            self.settle(l);
        }
    }

    /// Lets the kernel receive one part of an answer, unless it does already.
    fn receive_answer(&mut self, l: usize) {
        let link = &mut self.links[l];
        if link.receiving {
            return;
        }
        link.receiving = true;
        let kind = if link.head_done { Kind::fitting(link.left) } else { link.kind };
        let wait = if link.head_done || !link.head.is_empty() { 0 } else { WAIT_FIRST };
        let e = opcode::Recv::new(types::Fd(link.socket.as_raw_fd()), ptr::null_mut(), 0);
        let e = e.buf_group(kind as u16).ioprio(wait).build().flags(squeue::Flags::BUFFER_SELECT);
        self.push(e, LINK_READ, l);
    }

    fn link_read(&mut self, l: usize, result: i32, flags: u32) {
        let link = &mut self.links[l];
        (link.receiving, link.more) = (false, cqueue::sock_nonempty(flags));
        let lent = cqueue::buffer_select(flags);
        let Some(i) = link.client else {
            // It has closed, or sent what nobody asked for.
            lent.into_iter().for_each(|id| self.buffers.give_back(id));
            self.leave_idle(l);
            return self.settle(l);
        };
        match lent {
            Some(id) if link.head_done => {
                let take = link.count(result as usize);
                if link.left == Some(0) {
                    self.part(l);
                }
                self.clients[i].lent = Some(id);
                self.send(i, self.buffers.start(id), take);
            }
            Some(id) if link.sending => {
                // Nothing can answer a request that is still on its way.
                self.buffers.give_back(id);
                self.link_ended(l, i);
            }
            Some(id) => self.answer(l, i, id, result as usize),
            None if result == -libc::ENOBUFS => {
                link.starving = true;
                let kind = if link.head_done { Kind::fitting(link.left) } else { link.kind };
                self.starving[kind as usize].push((LINK_READ, l));
            }
            None => self.link_ended(l, i),
        }
    }

    /// Reads the start of an answer, and passes it on.
    fn answer(&mut self, l: usize, i: usize, id: u16, came: usize) {
        // SAFETY: the kernel has written this much, and the buffer is given back after the last use.
        let came = unsafe { self.buffers.bytes(id, came) };
        let (link, c) = (&mut self.links[l], &mut self.clients[i]);
        let mut whole = mem::take(&mut link.head);
        let one_piece = whole.is_empty();
        if !one_piece {
            whole.extend_from_slice(came);
        }
        let bytes = if one_piece { came } else { &whole };
        let mut fields = http::Fields::new();
        let r = match http::response(bytes, c.is_head, &mut fields) {
            Head::Ok(r) => r,
            Head::Partial if bytes.len() < ANSWER_HEAD => {
                link.head = if one_piece { came.to_vec() } else { whole };
                self.buffers.give_back(id);
                return self.receive_answer(l);
            }
            _ => {
                self.buffers.give_back(id);
                return self.stop_answer(l, i, Verdict::Deny(502));
            }
        };
        if let (Some(f), Some(t)) = (&self.shared.firewall, &mut c.inspection) {
            let mut verdict = f.response_head(&mut self.watch, t, b"HTTP/1.1", r.status, r.headers);
            if verdict == Verdict::Pass {
                verdict = f.response_body(&mut self.watch, t, None);
            }
            if verdict != Verdict::Pass {
                self.buffers.give_back(id);
                return self.stop_answer(l, i, verdict);
            }
        }
        (link.head_done, link.reusable) = (true, r.reusable);
        link.left = if let Body::Length(length) = r.body { Some(length) } else { None };
        let take = link.count(bytes.len() - r.head_len);
        c.keep_alive &= link.left.is_some();
        r.write(c.keep_alive, &mut self.scratch);
        let new = self.scratch.len();
        let (start, length) = if one_piece && new <= ROOM + r.head_len {
            // The new head goes right before the body, so one send carries both without copying the body.
            // SAFETY: there is room for it, and nothing reads the old head any more.
            let start = unsafe { self.buffers.start(id).add(r.head_len).sub(new) };
            unsafe { ptr::copy_nonoverlapping(self.scratch.as_ptr(), start, new) };
            c.lent = Some(id);
            (start.cast_const(), new + take)
        } else {
            self.scratch.extend_from_slice(&bytes[r.head_len..r.head_len + take]);
            c.text = mem::take(&mut self.scratch);
            let sent = (c.text.as_ptr(), c.text.len());
            self.buffers.give_back(id);
            sent
        };
        let link = &mut self.links[l];
        // The start of a large one is short, so that the rest does not have to be copied.
        let whole = link.left.map(|left| left + (r.head_len + take) as u64).filter(|&whole| whole <= LARGE);
        link.kind = whole.map_or(Kind::Short, |whole| Kind::fitting(Some(whole)));
        if link.left == Some(0) {
            self.part(l);
        } else if link.left.is_none_or(|left| left > LARGE / 2) {
            link.pipe = self.pipes.pop().or_else(|| Pipe::new().ok());
            if link.pipe.is_some() {
                return self.start_large(i, l, start, length);
            }
        }
        self.send(i, start, length);
    }

    /// Sends the start of a large answer, and the rest right after it.
    fn start_large(&mut self, i: usize, l: usize, start: *const u8, length: usize) {
        let c = &mut self.clients[i];
        // SAFETY: the bytes lie in what `text` or `lent` keeps.
        let sent = net::send_start(&c.socket, unsafe { slice::from_raw_parts(start, length) }).unwrap_or(0);
        if sent < length {
            // SAFETY: still inside.
            return self.send(i, unsafe { start.add(sent) }, length - sent);
        }
        let (text, lent) = (mem::take(&mut c.text), c.lent.take());
        self.keep_text(text);
        lent.into_iter().for_each(|id| self.buffers.give_back(id));
        self.pump(i, l);
    }

    /// Moves a body from the application to the client inside the kernel, until one of the two has to be waited for.
    fn pump(&mut self, i: usize, l: usize) {
        let (c, link) = (&self.clients[i], &mut self.links[l]);
        let Some(pipe) = &link.pipe else { return };
        let (mut moved, mut corked) = (0, false);
        while moved < TURN {
            if link.piped == 0 {
                match pipe.fill(&link.socket, link.left.map_or(TURN, |left| left.min(TURN as u64) as usize)) {
                    Ok(came @ 1..) => {
                        link.piped = came;
                        link.left = link.left.map(|left| left - came as u64);
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        if corked {
                            // Lets go what was held back for more to come.
                            let _ = c.socket.set_nodelay(true);
                        }
                        link.waiting = true;
                        let wanted = libc::POLLIN | libc::POLLRDHUP;
                        let e = opcode::PollAdd::new(types::Fd(link.socket.as_raw_fd()), wanted as u32).build();
                        return self.push(e, LINK_READY, l);
                    }
                    _ => return self.link_ended(l, i),
                }
            }
            corked = link.left.is_some_and(|left| left > 0);
            match pipe.drain(&c.socket, link.piped, corked) {
                Ok(went @ 1..) => {
                    link.piped -= went;
                    moved += went;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    let e = opcode::PollAdd::new(types::Fd(c.socket.as_raw_fd()), libc::POLLOUT as u32).build();
                    self.clients[i].pending += 1;
                    return self.push(e, CLIENT_READY, i);
                }
                _ => return self.close(i),
            }
            if link.piped == 0 && link.left == Some(0) {
                link.more = net::more_has_come(&link.socket);
                self.part(l);
                return self.finish(i);
            }
        }
        // The others are waiting.
        self.clients[i].pending += 1;
        self.push(opcode::Nop::new().build(), CLIENT_READY, i);
    }

    fn client_ready(&mut self, i: usize) {
        let c = &mut self.clients[i];
        c.pending -= 1;
        match c.link {
            Some(l) if !c.closing => self.pump(i, l),
            _ => self.close(i),
        }
    }

    fn link_ready(&mut self, l: usize) {
        let link = &mut self.links[l];
        link.waiting = false;
        match link.client {
            Some(i) => self.pump(i, l),
            None => self.settle(l),
        }
    }

    /// The application has closed a connection that a client still waits for, or sent what cannot be the answer.
    fn link_ended(&mut self, l: usize, i: usize) {
        let link = &mut self.links[l];
        let head_done = link.head_done;
        // It may have closed before it saw the request.
        let unseen = !head_done && !link.fresh && link.head.is_empty();
        let again = (unseen && self.clients[i].is_safe).then(|| link.request.clone());
        self.part(l);
        if head_done {
            // An answer that ends early must not look complete, and one without a length ends like this.
            self.close(i);
        } else if let Some(request) = again {
            self.connect(i, request);
        } else {
            self.refuse(i, 502, None);
        }
    }

    /// Gives up an answer before anything of it was sent.
    fn stop_answer(&mut self, l: usize, i: usize, verdict: Verdict) {
        self.part(l);
        self.follow(i, verdict);
    }

    /// Separates a connection to the application from its client, whose answer is complete or will never be.
    fn part(&mut self, l: usize) {
        let link = &mut self.links[l];
        // What comes after an answer could be taken for the next one.
        link.reusable &= link.left == Some(0) && link.piped == 0 && !link.more;
        if let Some(i) = link.client.take() {
            self.clients[i].link = None;
        }
        // What is left in a pipe would come out in the next answer.
        if let Some(pipe) = link.pipe.take()
            && link.piped == 0
            && self.pipes.len() < KEPT
        {
            self.pipes.push(pipe);
        }
        self.settle(l);
    }

    /// Keeps a connection to the application for the next request or closes it, once the kernel holds nothing of it.
    fn settle(&mut self, l: usize) {
        let link = &mut self.links[l];
        let held = link.sending || link.waiting;
        if link.reusable && !held {
            let request = mem::take(&mut link.request);
            (link.head_done, link.left, link.reusable) = (false, None, false);
            link.place = self.idle.len();
            self.idle.push(l);
            self.keep_text(request);
            // Shows at once if the application closes it.
            self.receive_answer(l);
        } else if held || link.receiving {
            if !link.reusable {
                let _ = link.socket.shutdown(Shutdown::Both);
            }
        } else if let Some(link) = self.links.remove(l) {
            self.close_socket(link.socket);
            self.keep_text(link.request);
        }
    }

    /// Takes a connection to the application out of those that wait for a request, if it is one of them.
    fn leave_idle(&mut self, l: usize) {
        let place = self.links[l].place;
        if self.idle.get(place) == Some(&l) {
            self.idle.swap_remove(place);
            if let Some(&moved) = self.idle.get(place) {
                self.links[moved].place = place;
            }
        }
    }
}
