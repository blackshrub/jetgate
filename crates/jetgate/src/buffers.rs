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
const MOST: usize = 256;
/// The numbers that each kind has for its buffers.
const PLACES: usize = 1024;
/// How many there are of each kind at first.
const FIRST: usize = 8;
/// Bytes left free before those that arrive. The new head of an answer is written there.
const ROOM: usize = 512;
/// Without io_uring it is known how much has come before the next buffer is chosen. So the short ones begin at any of these units, and
/// take no more of them than they fill. Most requests need one, and with a page for each, a worker would hold four times as much.
const UNIT: usize = 1024;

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

impl Registered {
    /// Gives the kernel the list. Ubuntu 24.04 checks the bytes at the end the wrong way round since its kernel 6.8.0-136: it refuses them
    /// only when they are zero (<https://bugs.launchpad.net/bugs/2162843>). All other kernels refuse the second question like the first one.
    fn give(mut self, mut ask: impl FnMut(&Self) -> io::Result<()>) -> io::Result<()> {
        ask(&self).or_else(|error| {
            self.rest[0] = 1;
            if error.raw_os_error() == Some(libc::EINVAL) { ask(&self) } else { Err(error) }
        })
    }
}

/// Which units of the short buffers are free, and how many each one has taken.
struct Units {
    free: [u64; PLACES / 64],
    taken: [u8; PLACES],
}

impl Units {
    /// So many of them are as long as a buffer can be.
    const WHOLE: usize = Kind::Short.size() / UNIT;

    /// The first ones of these units from which on there is room for a whole buffer.
    fn runs(units: u64) -> u64 {
        (1..Self::WHOLE).fold(units, |runs, n| runs & units >> n)
    }

    fn first(&self) -> Option<usize> {
        let (place, units) = self.free.iter().enumerate().find(|(_, units)| Self::runs(**units) != 0)?;
        Some(place * 64 + Self::runs(*units).trailing_zeros() as usize)
    }

    /// How many whole buffers have room side by side.
    fn whole(&self) -> usize {
        let count = |mut units: u64| {
            let mut found = 0;
            while Self::runs(units) != 0 {
                units &= !(((1 << Self::WHOLE) - 1) << Self::runs(units).trailing_zeros());
                found += 1;
            }
            found
        };
        self.free.iter().map(|units| count(*units)).sum()
    }

    fn set(&mut self, first: usize, count: usize, is_free: bool) {
        let these = ((1 << count) - 1) << (first % 64);
        let units = &mut self.free[first / 64];
        *units = if is_free { *units | these } else { *units & !these };
    }
}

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
    /// For the short ones without io_uring, which have no list then.
    units: Option<Box<Units>>,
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
            if self.ring.is_none() && kind == Kind::Short {
                pool.units = Some(Box::new(Units { free: [0; _], taken: [0; _] }));
            }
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
        let free = pool.units.as_ref().map_or_else(|| pool.count - pool.in_use, |units| units.whole());
        let more = wanted.saturating_sub(free).clamp(1, pool.count).min(pool.most - pool.count);
        pool.add(kind, more);
        free + more
    }

    /// Notes that the kernel has filled this one.
    pub fn count(&mut self, id: u16) {
        self.pools[usize::from(id) / PLACES].in_use += 1;
    }

    /// Takes over a buffer that the kernel has filled with this much.
    ///
    /// # Safety
    /// The kernel must have said so in a completion, and each completion counts once.
    pub unsafe fn lent(&self, id: u16, length: usize) -> Lent {
        let pool = &self.pools[usize::from(id) / PLACES];
        let size = pool.units.as_ref().map_or(pool.size, |units| usize::from(units.taken[usize::from(id) % PLACES]) * UNIT);
        Lent { id, size: size as u32, room: ROOM as u32, start: pool.start(usize::from(id)), length }
    }

    /// The free buffer that came back last, or the first one of the short ones: its number, its start and how much it takes.
    pub fn next(&self, kind: Kind) -> Option<(u16, *mut u8, usize)> {
        let pool = &self.pools[kind as usize];
        if let Some(units) = &pool.units {
            let id = kind as usize * PLACES + units.first()?;
            return Some((id as u16, pool.start(id), pool.size - ROOM));
        }
        let last = pool.tail.checked_sub(1)?;
        // SAFETY: there is an entry for each free buffer, and there are never more than the ring has places.
        let id = unsafe { (*pool.ring.add(usize::from(last))).bid() };
        Some((id, pool.start(usize::from(id)), pool.size - ROOM))
    }

    /// Takes the buffer that `next` has shown, with this much in it.
    pub fn take(&mut self, id: u16, length: usize) {
        let (pool, place) = (&mut self.pools[usize::from(id) / PLACES], usize::from(id) % PLACES);
        let Some(units) = &mut pool.units else {
            pool.tail -= 1;
            return;
        };
        let count = (ROOM + length).div_ceil(UNIT);
        units.set(place, count, false);
        units.taken[place] = count as u8;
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
        let pool = &mut self.pools[usize::from(id) / PLACES];
        pool.in_use -= 1;
        match &mut pool.units {
            Some(units) => units.set(usize::from(id) % PLACES, units.taken[usize::from(id) % PLACES].into(), true),
            None => pool.offer(usize::from(id)),
        }
    }
}

impl Pool {
    const NONE: Self = Self { ring: ptr::null_mut(), tail: 0, memory: ptr::null_mut(), size: 0, count: 0, in_use: 0, most: 0, units: None };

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
                let given =
                    about.give(|about| match libc::syscall(libc::SYS_io_uring_register, ring, REGISTER_BUFFERS, &raw const *about, 1) {
                        0.. => Ok(()),
                        _ => Err(io::Error::last_os_error()),
                    });
                if given.is_err() {
                    // The kernel has no claim on this mapping.
                    libc::munmap(memory.cast(), length);
                    return given.map(|()| Self::NONE);
                }
            }
            Ok(Self { ring: list, tail: 0, memory, size, count: 0, in_use: 0, most, units: None })
        }
    }

    fn start(&self, id: usize) -> *mut u8 {
        let size = if self.units.is_some() { UNIT } else { self.size };
        // SAFETY: inside the mapping.
        unsafe { self.memory.add(id % PLACES * size + ROOM) }
    }

    fn add(&mut self, kind: Kind, more: usize) {
        let new = self.count..self.count + more;
        self.count = new.end;
        match &mut self.units {
            Some(units) => new.for_each(|n| units.set(n * Units::WHOLE, Units::WHOLE, true)),
            None => new.for_each(|n| self.offer(kind as usize * PLACES + n)),
        }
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
    /// How long all of it is, and the free bytes before the start.
    size: u32,
    room: u32,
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
        if earlier > self.room() || at > self.length {
            return None;
        }
        // SAFETY: the room lies in the same buffer. It was written to or is still zero, so all of it can be read.
        self.start = unsafe { self.start.sub(earlier) };
        (self.room, self.length) = (self.room - earlier as u32, self.length + earlier);
        let end = at + earlier;
        self.bytes_mut()[end - bytes.len()..end].copy_from_slice(bytes);
        Some(earlier)
    }
}

impl Lent {
    pub fn room(&self) -> usize {
        self.room as usize
    }

    /// Writes from this place on, if the buffer is long enough.
    pub fn write_after(&mut self, at: usize, bytes: &[u8]) -> bool {
        // The room before the start and what follows it fill the buffer together, whatever was moved.
        let whole = (self.size - self.room) as usize;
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

#[test]
fn short_requests_share_their_pages() {
    let mut buffers = Buffers::new(None).unwrap();
    let mut take = |length: usize| {
        let (id, start, room) = buffers.next(Kind::Short)?;
        assert!(length <= room);
        // SAFETY: the buffer is free and has this much room.
        unsafe { ptr::write_bytes(start, id as u8, length) };
        buffers.take(id, length);
        buffers.count(id);
        // SAFETY: it was taken a moment ago, and counts once.
        Some(unsafe { buffers.lent(id, length) })
    };
    // One that is as long as it can be, and then short ones until there is no room for a long one any more.
    let whole = Kind::Short.size() - ROOM;
    let mut all: Vec<_> = std::iter::once(whole).chain(std::iter::repeat(100)).map_while(&mut take).collect();
    assert_eq!(all.len(), 1 + (FIRST - 1) * Units::WHOLE - (Units::WHOLE - 1));
    // More of them are in use than there were long ones, and whoever found none gets some all the same.
    assert_eq!(buffers.find(Kind::Short, 3), 3);
    for lent in &mut all {
        let (id, length) = (lent.id as u8, lent.length);
        assert!(lent.bytes_mut().iter().all(|byte| *byte == id));
        // Nobody writes into what belongs to the next one.
        let rest = (ROOM + length).next_multiple_of(UNIT) - ROOM - length;
        assert!(!lent.write_after(length, &vec![id; rest + 1]) && lent.write_after(length, &vec![id; rest]));
        assert_eq!(lent.write_before(0, &[id; ROOM]), Some(ROOM));
    }
    for lent in &mut all {
        let id = lent.id as u8;
        assert!(lent.bytes_mut().iter().all(|byte| *byte == id));
    }
    let ids: Vec<_> = all.into_iter().map(|lent| std::mem::ManuallyDrop::new(lent).id).collect();
    ids.iter().for_each(|&id| buffers.give_back(id));
    let units = buffers.pools[Kind::Short as usize].units.as_ref().unwrap();
    assert_eq!((units.whole(), units.first()), (FIRST + 3, Some(0)));
}

#[test]
fn a_kernel_that_checks_the_reserved_bytes_the_wrong_way_round_gets_the_list() {
    let asked = |is_right: fn(u64) -> bool, code: i32| {
        let mut asked = Vec::new();
        let list = Registered { list: 4096, count: 256, group: 0, flags: 0, rest: [0; 3] };
        let given = list.give(|about| {
            asked.push(about.rest[0]);
            if is_right(about.rest[0]) { Ok(()) } else { Err(io::Error::from_raw_os_error(code)) }
        });
        (asked, given.map_err(|error| error.raw_os_error().unwrap()))
    };
    assert_eq!(asked(|rest| rest == 0, libc::EINVAL), (vec![0], Ok(())));
    assert_eq!(asked(|rest| rest != 0, libc::EINVAL), (vec![0, 1], Ok(())));
    // One that has no such lists, and one without memory for them.
    assert_eq!(asked(|_| false, libc::EINVAL), (vec![0, 1], Err(libc::EINVAL)));
    assert_eq!(asked(|_| false, libc::ENOMEM), (vec![0], Err(libc::ENOMEM)));
}
