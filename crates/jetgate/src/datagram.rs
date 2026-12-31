//! Datagrams as the kernel hands them over and takes them: with an address, and with notes beside the bytes.
use crate::net::Address;
use std::{
    io, mem,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::fd::{AsRawFd, RawFd},
    ptr,
};

/// What io_uring writes before a datagram: how long its address, its notes and it itself are, and flags.
const LENGTHS: usize = 16;
/// The room for its address, and for the notes.
const NAME: usize = 32;
const NOTES: usize = 128;
const START: usize = LENGTHS + NAME + NOTES;
/// A note begins with its length, and with what it is about.
const NOTE: usize = size_of::<libc::cmsghdr>();

/// The mark for a path without queues, which stands on all that HTTP/3 sends unless the network swallows it.
pub const USUAL_MARK: u8 = 2;

/// The message for `Ask::Datagrams`. It only says how much room there is for the address and the notes.
pub fn shape() -> *const libc::msghdr {
    struct Shape(libc::msghdr);
    // SAFETY: it has no pointer to anything, and nobody writes to it.
    unsafe impl Sync for Shape {}
    static SHAPE: Shape = {
        // SAFETY: these are numbers and pointers, for which zeros are valid.
        let mut shape: libc::msghdr = unsafe { mem::zeroed() };
        (shape.msg_namelen, shape.msg_controllen) = (NAME as u32, NOTES as _);
        Shape(shape)
    };
    &raw const SHAPE.0
}

/// Fills a buffer in the way of io_uring. Returns how much of it is used, or less than nothing after an error.
///
/// # Safety
/// The buffer has to have this much room, and nobody else may use it.
pub unsafe fn receive(from: RawFd, start: *mut u8, room: usize) -> isize {
    // SAFETY: all of it lies in the buffer, and the kernel uses the pointers only during the call.
    unsafe {
        let mut place = libc::iovec { iov_base: start.add(START).cast(), iov_len: room - START };
        let mut message: libc::msghdr = mem::zeroed();
        (message.msg_name, message.msg_namelen) = (start.add(LENGTHS).cast(), NAME as u32);
        (message.msg_control, message.msg_controllen) = (start.add(LENGTHS + NAME).cast(), NOTES as _);
        (message.msg_iov, message.msg_iovlen) = (&raw mut place, 1);
        let length = libc::recvmsg(from, &raw mut message, 0);
        if length < 0 {
            return length;
        }
        let lengths = [message.msg_namelen, message.msg_controllen as u32, length as u32, message.msg_flags as u32];
        start.cast::<[u32; 4]>().write_unaligned(lengths);
        START as isize + length
    }
}

/// What came in one go from one sender.
pub struct Batch<'a> {
    pub from: SocketAddr,
    /// Which of our addresses it has reached, if the socket has more than one.
    pub to: Option<IpAddr>,
    /// What the network says about its queues.
    pub mark: Option<u8>,
    /// All datagrams are as long as this, only the last one may be shorter.
    pub segment: usize,
    pub bytes: &'a [u8],
    /// All that the kernel has written before the bytes.
    head: &'a [u8],
}

/// Hands one of these datagrams to the server that it belongs to, the way it came. Without room for it, it is lost, as a network loses
/// what is too much.
pub fn pass_on(to: &impl AsRawFd, batch: &Batch, one: &[u8]) -> io::Result<()> {
    let part = |bytes: &[u8]| libc::iovec { iov_base: bytes.as_ptr().cast_mut().cast(), iov_len: bytes.len() };
    let mut parts = [part(batch.head), part(one)];
    // SAFETY: all parts live until the call is over, and the kernel only reads them.
    let sent = unsafe {
        let mut message: libc::msghdr = mem::zeroed();
        (message.msg_iov, message.msg_iovlen) = (parts.as_mut_ptr(), parts.len() as _);
        libc::sendmsg(to.as_raw_fd(), &raw const message, libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL)
    };
    if sent < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

/// What another server has passed on lies in a datagram of its own.
pub fn inner(buffer: &[u8]) -> &[u8] {
    buffer.get(START..).unwrap_or_default()
}

/// Reads what the kernel has written into a buffer.
pub fn read(buffer: &[u8]) -> Option<Batch<'_>> {
    let (head, bytes) = buffer.split_at_checked(START)?;
    let number = |at: usize| u32::from_ne_bytes(head[at..at + 4].try_into().unwrap_or_default()) as usize;
    let mut batch = Batch { from: address(&head[LENGTHS..LENGTHS + NAME])?, to: None, mark: None, segment: bytes.len(), bytes, head };
    let mut notes = &head[LENGTHS + NAME..][..number(4).min(NOTES)];
    while let Some(start) = notes.first_chunk::<NOTE>() {
        let length = usize::from_ne_bytes(*start.first_chunk()?);
        let about = |at: usize| i32::from_ne_bytes(start[at..at + 4].try_into().unwrap_or_default());
        let data = notes.get(NOTE..length)?;
        match (about(NOTE - 8), about(NOTE - 4)) {
            // The number of a network device comes first, and an address that only matters for sending.
            (libc::IPPROTO_IP, libc::IP_PKTINFO) => batch.to = Some(Ipv4Addr::from(*data.get(8..)?.first_chunk()?).into()),
            (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) => batch.to = Some(Ipv6Addr::from(*data.first_chunk()?).into()),
            (libc::IPPROTO_IP, libc::IP_TOS) => batch.mark = Some(data.first()? & 3),
            (libc::IPPROTO_IPV6, libc::IPV6_TCLASS) => batch.mark = Some(i32::from_ne_bytes(*data.first_chunk()?) as u8 & 3),
            (libc::SOL_UDP, libc::UDP_GRO) => batch.segment = i32::from_ne_bytes(*data.first_chunk()?).max(1) as usize,
            _ => {}
        }
        notes = notes.get(length.next_multiple_of(size_of::<usize>())..).unwrap_or_default();
    }
    Some(batch)
}

fn address(raw: &[u8]) -> Option<SocketAddr> {
    let port = u16::from_be_bytes([raw[2], raw[3]]);
    match i32::from(u16::from_ne_bytes([raw[0], raw[1]])) {
        libc::AF_INET => Some((Ipv4Addr::from(*raw[4..].first_chunk()?), port).into()),
        libc::AF_INET6 => {
            let scope = u32::from_ne_bytes(*raw[24..].first_chunk()?);
            Some(std::net::SocketAddrV6::new(Ipv6Addr::from(*raw[8..].first_chunk()?), port, 0, scope).into())
        }
        _ => None,
    }
}

/// Sends this message at once. Nothing comes back when the socket has no room for it yet.
pub fn give(through: &impl AsRawFd, message: &mut Message) -> Option<io::Result<()>> {
    // SAFETY: the message stays where it is until the call is over, and the kernel only reads it.
    if unsafe { libc::sendmsg(through.as_raw_fd(), message.raw(), libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL) } >= 0 {
        return Some(Ok(()));
    }
    let error = io::Error::last_os_error();
    (!matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted)).then_some(Err(error))
}

/// Sends datagrams at once, from where they lie. All are as long as `segment`, only the last one may be shorter. A socket that is
/// connected knows where `to` send them, and they leave from the address `from`.
pub fn send(through: &impl AsRawFd, to: Option<SocketAddr>, from: Option<IpAddr>, bytes: &[u8], segment: usize) -> io::Result<()> {
    let is_one = segment >= bytes.len();
    let mut message = Message::default();
    message.note(from, (!is_one).then_some(segment), None);
    let mut place = libc::iovec { iov_base: bytes.as_ptr().cast_mut().cast(), iov_len: bytes.len() };
    if let Some(to) = to {
        message.to.set(to);
        let (address, length) = message.to.raw();
        (message.raw.msg_name, message.raw.msg_namelen) = (address.cast_mut().cast(), length);
    }
    (message.raw.msg_iov, message.raw.msg_iovlen) = (&raw mut place, 1);
    if message.raw.msg_controllen > 0 {
        message.raw.msg_control = message.notes.0.as_mut_ptr().cast();
    }
    // SAFETY: all parts live until the call is over, and the kernel only reads them.
    if unsafe { libc::sendmsg(through.as_raw_fd(), &raw const message.raw, libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL) } >= 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    // The way out may take only shorter ones, or no more than one at a time.
    if !is_one && matches!(error.raw_os_error(), Some(libc::EINVAL | libc::EMSGSIZE | libc::EIO)) {
        return bytes.chunks(segment.max(1)).try_for_each(|one| send(through, to, from, one, one.len()));
    }
    Err(error)
}

/// Memory for notes, which have to begin at even places.
#[repr(align(8))]
struct Notes([u8; 96]);

/// Datagrams for one receiver, as the kernel wants to have them. It must not move until they have left.
pub struct Message {
    raw: libc::msghdr,
    to: Address,
    notes: Notes,
    place: libc::iovec,
    pub bytes: Vec<u8>,
}

impl Default for Message {
    fn default() -> Self {
        let place = libc::iovec { iov_base: ptr::null_mut(), iov_len: 0 };
        // SAFETY: these are numbers and pointers, for which zeros are valid.
        Self { raw: unsafe { mem::zeroed() }, to: Address::default(), notes: Notes([0; 96]), place, bytes: Vec::new() }
    }
}

impl Message {
    /// Writes on it where the bytes go. They are cut into pieces of this size. The answer leaves from the address `from`.
    pub fn direct(&mut self, to: SocketAddr, from: Option<IpAddr>, segment: Option<usize>, mark: Option<u8>) {
        let segment = segment.filter(|&segment| segment < self.bytes.len());
        self.note(from, segment, (mark != Some(USUAL_MARK)).then(|| (to.is_ipv4(), mark.unwrap_or(0))));
        self.to.set(to);
    }

    /// What the kernel should know besides the bytes. A mark comes with whether it is for IPv4.
    fn note(&mut self, from: Option<IpAddr>, segment: Option<usize>, mark: Option<(bool, u8)>) {
        let mut used = 0;
        let mut add = |level: i32, about: i32, data: &[u8]| {
            let length = NOTE + data.len();
            let note = &mut self.notes.0[used..used + length.next_multiple_of(size_of::<usize>())];
            note[..size_of::<usize>()].copy_from_slice(&length.to_ne_bytes());
            note[NOTE - 8..NOTE - 4].copy_from_slice(&level.to_ne_bytes());
            note[NOTE - 4..NOTE].copy_from_slice(&about.to_ne_bytes());
            note[NOTE..length].copy_from_slice(data);
            used += note.len();
        };
        match from {
            Some(IpAddr::V4(from)) => {
                let mut info = [0; 12];
                info[4..8].copy_from_slice(&from.octets());
                add(libc::IPPROTO_IP, libc::IP_PKTINFO, &info);
            }
            Some(IpAddr::V6(from)) => {
                let mut info = [0; 20];
                info[..16].copy_from_slice(&from.octets());
                add(libc::IPPROTO_IPV6, libc::IPV6_PKTINFO, &info);
            }
            None => {}
        }
        if let Some((is_ipv4, mark)) = mark {
            let mark = i32::from(mark).to_ne_bytes();
            let (level, about) = if is_ipv4 { (libc::IPPROTO_IP, libc::IP_TOS) } else { (libc::IPPROTO_IPV6, libc::IPV6_TCLASS) };
            add(level, about, &mark);
        }
        if let Some(segment) = segment {
            add(libc::SOL_UDP, libc::UDP_SEGMENT, &(segment as u16).to_ne_bytes());
        }
        self.raw.msg_controllen = used as _;
    }

    /// The pointers in it hold for as long as it does not move or change.
    pub fn raw(&mut self) -> *const libc::msghdr {
        let (address, length) = self.to.raw();
        (self.raw.msg_name, self.raw.msg_namelen) = (address.cast_mut().cast(), length);
        self.place = libc::iovec { iov_base: self.bytes.as_mut_ptr().cast(), iov_len: self.bytes.len() };
        (self.raw.msg_iov, self.raw.msg_iovlen) = (&raw mut self.place, 1);
        self.raw.msg_control = if self.raw.msg_controllen > 0 { self.notes.0.as_mut_ptr().cast() } else { ptr::null_mut() };
        &raw const self.raw
    }
}
