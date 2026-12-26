//! Buffers that all connections of a worker share. The kernel takes one only when bytes have arrived, so a connection that
//! waits holds none.
use io_uring::{Submitter, types::BufRingEntry};
use std::{io, mem, ptr, slice};

/// The most there can be of a kind, a power of two.
const MOST: usize = 1024;
/// How many there are of each kind at first.
const FIRST: usize = 8;
/// Bytes left free before those that arrive. The new head of an answer is written there.
pub const ROOM: usize = 512;

/// The kinds of buffers. Each is a group of its own for the kernel.
#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    /// For a request, or for the start of an answer that goes on through a pipe.
    Short,
    /// For a whole answer, as long as it is not much longer than most pages are. What it does not fill takes no memory.
    Long,
}

impl Kind {
    pub const ALL: [Self; 2] = [Self::Short, Self::Long];

    const fn size(self) -> usize {
        match self {
            Self::Short => 4 * 1024,
            Self::Long => 20 * 1024,
        }
    }

    /// The kind for this much, or for something of unknown length.
    pub fn fitting(length: Option<u64>) -> Self {
        if length.is_some_and(|length| length <= (Self::Short.size() - ROOM) as u64) { Self::Short } else { Self::Long }
    }
}

struct Pool {
    /// Where the kernel finds the free ones.
    ring: *mut BufRingEntry,
    tail: u16,
    memory: *mut u8,
    size: usize,
    count: usize,
    /// One came back since this was last asked.
    returned: bool,
}

pub struct Buffers {
    pools: [Pool; 2],
}

impl Buffers {
    pub fn new(submitter: &Submitter) -> io::Result<Self> {
        let [short, long] = Kind::ALL.map(|kind| Pool::new(submitter, kind));
        let mut buffers = Self { pools: [short?, long?] };
        Kind::ALL.iter().for_each(|&kind| _ = buffers.grow(kind, FIRST));
        Ok(buffers)
    }

    /// Adds buffers for connections that found none. Returns whether asking again can help them.
    pub fn grow(&mut self, kind: Kind, wanted: usize) -> bool {
        let pool = &mut self.pools[kind as usize];
        let more = wanted.min(MOST - pool.count);
        (pool.count..pool.count + more).for_each(|n| pool.give_back(kind as usize * MOST + n));
        pool.count += more;
        mem::take(&mut pool.returned)
    }

    /// Where the bytes in a buffer start.
    pub fn start(&self, id: u16) -> *mut u8 {
        self.pools[usize::from(id) / MOST].start(usize::from(id))
    }

    /// The bytes in a buffer.
    ///
    /// # Safety
    /// The kernel must have written that many, and the buffer must not be given back while they are in use.
    pub unsafe fn bytes<'a>(&self, id: u16, length: usize) -> &'a [u8] {
        // SAFETY: see above.
        unsafe { slice::from_raw_parts(self.start(id), length) }
    }

    /// Lets the kernel use a buffer again.
    pub fn give_back(&mut self, id: u16) {
        self.pools[usize::from(id) / MOST].give_back(usize::from(id));
    }
}

impl Pool {
    fn new(submitter: &Submitter, kind: Kind) -> io::Result<Self> {
        let size = kind.size();
        let length = MOST * (size + size_of::<BufRingEntry>());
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
            let ring = memory.add(MOST * size).cast::<BufRingEntry>();
            submitter.register_buf_ring_with_flags(ring as u64, MOST as u16, kind as u16, 0)?;
            Ok(Self { ring, tail: 0, memory, size, count: 0, returned: false })
        }
    }

    fn start(&self, id: usize) -> *mut u8 {
        // SAFETY: inside the mapping.
        unsafe { self.memory.add(id % MOST * self.size + ROOM) }
    }

    fn give_back(&mut self, id: usize) {
        let start = self.start(id);
        // SAFETY: the ring has a place for every buffer, and the kernel reads one only after its tail has moved past it.
        unsafe {
            let entry = &mut *self.ring.add(usize::from(self.tail) % MOST);
            entry.set_addr(start as u64);
            entry.set_len((self.size - ROOM) as u32);
            entry.set_bid(id as u16);
            self.tail = self.tail.wrapping_add(1);
            BufRingEntry::publish_tail(self.ring, self.tail);
        }
        self.returned = true;
    }
}
