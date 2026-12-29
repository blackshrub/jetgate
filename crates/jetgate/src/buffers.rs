//! Buffers that all connections of a worker share. The kernel takes one only when bytes have arrived, so a connection that
//! waits holds none.
use crate::runtime::here;
use io_uring::types::BufRingEntry;
use std::{
    io,
    os::fd::{AsRawFd, RawFd},
    ptr, slice,
};

/// The most there can be of any kind. They are used in turn, so all of them should fit into the cache of the processor. If more
/// connections than this have something at once, the kernel keeps it until it is their turn.
const MOST: usize = 128;
/// How many there are of each kind at first.
const FIRST: usize = 8;
/// Bytes left free before those that arrive. The new head of an answer is written there.
const ROOM: usize = 512;

/// The kinds of buffers. Each is a group of its own for the kernel.
#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    /// For a request, or for the start of an answer that goes on through a pipe.
    Short,
    /// For a whole answer, as long as it is not much longer than most pages are. What it does not fill takes no memory.
    Long,
    /// For all datagrams that the kernel hands over at once, with their address. Nothing else may take these: datagrams cannot come in
    /// without one, and whoever is slow keeps what he has.
    Wide,
    /// For as much as possible of a long answer.
    Large,
}

impl Kind {
    pub const ALL: [Self; 4] = [Self::Short, Self::Long, Self::Wide, Self::Large];

    pub const fn size(self) -> usize {
        match self {
            Self::Short => 4 * 1024,
            Self::Long => 20 * 1024,
            Self::Wide | Self::Large => 68 * 1024,
        }
    }

    /// How many there can be, a power of two.
    const fn most(self) -> usize {
        match self {
            Self::Short | Self::Long => MOST,
            Self::Wide | Self::Large => 64,
        }
    }

    /// The data and the list of buffers share one mapping.
    const fn mapping(self) -> usize {
        self.most() * (self.size() + size_of::<BufRingEntry>())
    }

    /// The kind for this much, or for something of unknown length.
    pub fn fitting(length: Option<u64>) -> Self {
        if length.is_some_and(|length| length <= (Self::Short.size() - ROOM) as u64) { Self::Short } else { Self::Long }
    }
}

/// What the kernel wants to know about a list of buffers (`io_uring_buf_reg`), and the number of this request.
#[repr(C)]
struct Registered {
    list: u64,
    count: u32,
    group: u16,
    flags: u16,
    rest: [u64; 3],
}

const REGISTER_BUFFERS: u32 = 22;

struct Pool {
    /// Where the kernel finds the free ones. Without io_uring they are taken from its end.
    ring: *mut BufRingEntry,
    tail: u16,
    memory: *mut u8,
    size: usize,
    /// How many there are, how many of them somebody has, and how many there can be.
    count: usize,
    in_use: usize,
    most: usize,
}

pub struct Buffers {
    pools: [Pool; Kind::ALL.len()],
    /// The ring that takes them, if there is one.
    ring: Option<RawFd>,
}

impl Buffers {
    /// Some kernels report all receive operations but reject the buffer lists they need.
    /// Use the same registration as a worker before choosing one engine for all workers.
    pub fn check(ring: io_uring::IoUring) -> io::Result<()> {
        let kind = Kind::Short;
        let pool = Pool::new(Some(ring.as_raw_fd()), kind)?;
        drop(ring);
        // SAFETY: this private ring had no requests, and nothing else uses the mapping.
        if unsafe { libc::munmap(pool.memory.cast(), kind.mapping()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Without a ring that takes them, `next` and `take` do. The largest have to be asked for.
    pub fn new(ring: Option<RawFd>) -> io::Result<Self> {
        let mut buffers = Self { pools: [Pool::NONE; Kind::ALL.len()], ring };
        buffers.make(Kind::Short)?;
        buffers.make(Kind::Long)?;
        Ok(buffers)
    }

    /// Sees to it that there are buffers of this kind.
    pub fn make(&mut self, kind: Kind) -> io::Result<()> {
        let pool = &mut self.pools[kind as usize];
        if pool.most == 0 {
            *pool = Pool::new(self.ring, kind)?;
            pool.add(kind, FIRST);
        }
        Ok(())
    }

    #[cfg(test)]
    pub fn made(&self, kind: Kind) -> usize {
        self.pools[kind as usize].count
    }

    /// How many pages the buffers take.
    #[cfg(test)]
    pub fn pages(&self) -> usize {
        let of = |pool: &Pool| {
            let length = pool.count * pool.size;
            let mut there = vec![0; length / 4096];
            // SAFETY: inside the mapping, and there is a byte for each page.
            assert_eq!(unsafe { libc::mincore(pool.memory.cast(), length, there.as_mut_ptr()) }, 0);
            there.iter().filter(|page| **page & 1 == 1).count()
        };
        self.pools.iter().filter(|pool| pool.count > 0).map(of).sum()
    }

    /// How many are free for those that found none. Each time there are a few more of them, up to the most there can be.
    pub fn find(&mut self, kind: Kind, wanted: usize) -> usize {
        let pool = &mut self.pools[kind as usize];
        let free = pool.count - pool.in_use;
        let more = wanted.saturating_sub(free).clamp(1, pool.count).min(pool.most - pool.count);
        pool.add(kind, more);
        free + more
    }

    /// Notes that the kernel has filled this one.
    pub fn count(&mut self, id: u16) {
        self.pools[usize::from(id) / MOST].in_use += 1;
    }

    /// Takes over a buffer that the kernel has filled with this much.
    ///
    /// # Safety
    /// The kernel must have said so in a completion, and each completion counts once.
    pub unsafe fn lent(&self, id: u16, length: usize) -> Lent {
        Lent { id, room: ROOM, start: self.pools[usize::from(id) / MOST].start(usize::from(id)), length }
    }

    /// The free buffer that came back last: its number, its start and how much it takes.
    pub fn next(&self, kind: Kind) -> Option<(u16, *mut u8, usize)> {
        let pool = &self.pools[kind as usize];
        let last = pool.tail.checked_sub(1)?;
        // SAFETY: there is an entry for each free buffer, and there are never more than the ring has places.
        let id = unsafe { (*pool.ring.add(usize::from(last))).bid() };
        Some((id, pool.start(usize::from(id)), pool.size - ROOM))
    }

    /// Takes the buffer that `next` has shown.
    pub fn take(&mut self, kind: Kind) {
        self.pools[kind as usize].tail -= 1;
    }

    /// Gives back the pages of the buffers, where nobody has one. They come back empty when they are needed. Without a call of the
    /// kernel under way, and with all that it has said dealt with, none of them holds anything.
    pub fn rest(&mut self) {
        for pool in self.pools.iter().filter(|pool| pool.count > 0 && pool.in_use == 0) {
            // SAFETY: inside the mapping, before the list that the kernel reads. Nobody has any of these bytes now.
            unsafe { libc::madvise(pool.memory.cast(), pool.count * pool.size, libc::MADV_DONTNEED) };
        }
    }

    /// Lets the kernel use a buffer again.
    pub fn give_back(&mut self, id: u16) {
        let pool = &mut self.pools[usize::from(id) / MOST];
        pool.in_use -= 1;
        pool.offer(usize::from(id));
    }
}

impl Pool {
    const NONE: Self = Self { ring: ptr::null_mut(), tail: 0, memory: ptr::null_mut(), size: 0, count: 0, in_use: 0, most: 0 };

    fn new(ring: Option<RawFd>, kind: Kind) -> io::Result<Self> {
        let (size, most) = (kind.size(), kind.most());
        let length = kind.mapping();
        // SAFETY: a new mapping. Its pages take memory once they are used, and the ring in it is as large as it is said to be.
        unsafe {
            let (access, how) = (libc::PROT_READ | libc::PROT_WRITE, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE);
            let memory = libc::mmap(ptr::null_mut(), length, access, how, -1, 0);
            if memory == libc::MAP_FAILED {
                return Err(io::Error::last_os_error());
            }
            // A huge page would take the memory of hundreds of buffers for the first one.
            libc::madvise(memory, length, libc::MADV_NOHUGEPAGE);
            let memory = memory.cast::<u8>();
            let list = memory.add(most * size).cast::<BufRingEntry>();
            if let Some(ring) = ring {
                let about = Registered { list: list as u64, count: most as u32, group: kind as u16, flags: 0, rest: [0; 3] };
                if libc::syscall(libc::SYS_io_uring_register, ring, REGISTER_BUFFERS, &raw const about, 1) < 0 {
                    let error = io::Error::last_os_error();
                    // Registration failed, so the kernel has no claim on this mapping.
                    libc::munmap(memory.cast(), length);
                    return Err(error);
                }
            }
            Ok(Self { ring: list, tail: 0, memory, size, count: 0, in_use: 0, most })
        }
    }

    fn start(&self, id: usize) -> *mut u8 {
        // SAFETY: inside the mapping.
        unsafe { self.memory.add(id % MOST * self.size + ROOM) }
    }

    fn add(&mut self, kind: Kind, more: usize) {
        (self.count..self.count + more).for_each(|n| self.offer(kind as usize * MOST + n));
        self.count += more;
    }

    fn offer(&mut self, id: usize) {
        let start = self.start(id);
        // SAFETY: the ring has a place for every buffer, and the kernel reads one only after its tail has moved past it.
        unsafe {
            let entry = &mut *self.ring.add(usize::from(self.tail) % self.most);
            entry.set_addr(start as u64);
            entry.set_len((self.size - ROOM) as u32);
            entry.set_bid(id as u16);
            self.tail = self.tail.wrapping_add(1);
            BufRingEntry::publish_tail(self.ring, self.tail);
        }
    }
}

/// A buffer that the kernel has filled. It goes back when it is dropped.
pub struct Lent {
    id: u16,
    /// Free bytes before the start.
    room: usize,
    start: *mut u8,
    length: usize,
}

impl Lent {
    pub fn bytes(&self) -> &[u8] {
        // SAFETY: the kernel has written them, and leaves the buffer alone until it gets it back.
        unsafe { slice::from_raw_parts(self.start, self.length) }
    }

    pub fn bytes_mut(&mut self) -> &mut [u8] {
        // SAFETY: as above, and nobody else has it.
        unsafe { slice::from_raw_parts_mut(self.start, self.length) }
    }

    /// Writes right before the byte at this place, if there is room. Returns by how much the bytes start earlier now.
    pub fn write_before(&mut self, at: usize, bytes: &[u8]) -> Option<usize> {
        let earlier = bytes.len().saturating_sub(at);
        if earlier > self.room || at > self.length {
            return None;
        }
        // SAFETY: the room lies in the same buffer. It was written to or is still zero, so all of it can be read.
        self.start = unsafe { self.start.sub(earlier) };
        (self.room, self.length) = (self.room - earlier, self.length + earlier);
        let end = at + earlier;
        self.bytes_mut()[end - bytes.len()..end].copy_from_slice(bytes);
        Some(earlier)
    }
}

impl Lent {
    pub fn room(&self) -> usize {
        self.room
    }

    /// Writes from this place on, if the buffer is long enough.
    pub fn write_after(&mut self, at: usize, bytes: &[u8]) -> bool {
        // The room before the start and what follows it fill the buffer together, whatever was moved.
        let whole = Kind::ALL[usize::from(self.id) / MOST].size() - self.room;
        if at > self.length || at + bytes.len() > whole {
            return false;
        }
        self.length = self.length.max(at + bytes.len());
        // The mapping starts out as zeros, so what lies behind the length can be read too.
        self.bytes_mut()[at..at + bytes.len()].copy_from_slice(bytes);
        true
    }
}

impl Drop for Lent {
    fn drop(&mut self) {
        here().give_back(self.id);
    }
}
