//! What the server asks the kernel for without a ring.
use std::{
    io::{self, PipeReader, PipeWriter},
    net::{SocketAddr, SocketAddrV4, TcpListener, TcpStream},
    os::fd::{AsRawFd, FromRawFd, RawFd},
    ptr,
};

fn checked(result: i32) -> io::Result<i32> {
    if result < 0 { Err(io::Error::last_os_error()) } else { Ok(result) }
}

fn moved(result: isize) -> io::Result<usize> {
    if result < 0 { Err(io::Error::last_os_error()) } else { Ok(result as usize) }
}

/// A new socket. Nothing that is asked of it directly waits.
fn socket() -> io::Result<RawFd> {
    // SAFETY: the call takes no pointer.
    checked(unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, 0) })
}

/// A socket that can be connected to the application.
pub fn unconnected() -> io::Result<TcpStream> {
    // SAFETY: a descriptor that belongs to nobody else.
    let socket = unsafe { TcpStream::from_raw_fd(socket()?) };
    socket.set_nodelay(true)?;
    Ok(socket)
}

/// An address the way the kernel reads it.
pub fn raw(address: SocketAddrV4) -> libc::sockaddr_in {
    libc::sockaddr_in {
        sin_family: libc::AF_INET as u16,
        sin_port: address.port().to_be(),
        sin_addr: libc::in_addr { s_addr: u32::from(*address.ip()).to_be() },
        sin_zero: [0; 8],
    }
}

fn listen(address: SocketAddr) -> io::Result<TcpListener> {
    let SocketAddr::V4(v4) = address else {
        return Err(io::Error::other("M0 listens on IPv4 only"));
    };
    // SAFETY: plain calls on a descriptor that belongs to the listener made right after its creation.
    unsafe {
        let listener = TcpListener::from_raw_fd(socket()?);
        let one: i32 = 1;
        for (level, name) in [
            (libc::SOL_SOCKET, libc::SO_REUSEADDR),
            (libc::SOL_SOCKET, libc::SO_REUSEPORT),
            // Accepted sockets inherit this from the listener.
            (libc::IPPROTO_TCP, libc::TCP_NODELAY),
        ] {
            checked(libc::setsockopt(listener.as_raw_fd(), level, name, (&raw const one).cast(), 4))?;
        }
        let address = raw(v4);
        checked(libc::bind(listener.as_raw_fd(), (&raw const address).cast(), size_of_val(&address) as u32))?;
        checked(libc::listen(listener.as_raw_fd(), 4096))?;
        Ok(listener)
    }
}

/// One listener per worker, between which the kernel spreads the connections. Port 0 means any free port.
pub fn listeners(address: SocketAddr, count: usize) -> io::Result<Vec<TcpListener>> {
    let first = listen(address)?;
    let address = first.local_addr()?;
    let more = (1..count).map(|_| listen(address));
    std::iter::once(Ok(first)).chain(more).collect()
}

/// Allows as many open connections as the system lets this process ask for.
pub fn raise_file_limit() {
    let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: both calls get a valid struct. If they fail, the limit stays as it was.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit) == 0 {
            limit.rlim_cur = limit.rlim_max;
            libc::setrlimit(libc::RLIMIT_NOFILE, &raw const limit);
        }
    }
}

/// The processor cores this process may use.
pub fn cores() -> Vec<usize> {
    // SAFETY: the set is plain numbers, for which zeros are valid, and its real size is passed.
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::sched_getaffinity(0, size_of_val(&set), &raw mut set);
        (0..libc::CPU_SETSIZE as usize).filter(|&core| libc::CPU_ISSET(core, &set)).collect()
    }
}

/// Keeps this thread on one core.
pub fn stay_on(core: usize) {
    // SAFETY: as above. If it fails, the scheduler goes on choosing.
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_SET(core, &mut set);
        libc::sched_setaffinity(0, size_of_val(&set), &raw const set);
    }
}

/// Gives back the memory of the code that has run so far. Most of it is not needed again, and the kernel loads what is.
pub fn forget_code() {
    unsafe extern "C" {
        /// The linker puts these around the parts of the program that never change.
        static __executable_start: u8;
        static etext: u8;
    }
    // SAFETY: nothing in this range was ever written to, so it can be read from the file again.
    unsafe {
        let (start, end) = (&raw const __executable_start, &raw const etext);
        libc::madvise(start.cast_mut().cast(), end.offset_from_unsigned(start), libc::MADV_DONTNEED);
    }
}

/// Sends what the socket takes at once, and tells the kernel that more follows.
pub fn send_start(to: &TcpStream, bytes: &[u8]) -> io::Result<usize> {
    let flags = libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL | libc::MSG_MORE;
    // SAFETY: the bytes are borrowed for the time of the call.
    moved(unsafe { libc::send(to.as_raw_fd(), bytes.as_ptr().cast(), bytes.len(), flags) })
}

/// Whether something waits to be received, or the other side has closed.
pub fn more_has_come(from: &TcpStream) -> bool {
    let mut byte = 0u8;
    // SAFETY: there is room for the one byte that is asked for.
    let looked = moved(unsafe { libc::recv(from.as_raw_fd(), (&raw mut byte).cast(), 1, libc::MSG_PEEK | libc::MSG_DONTWAIT) });
    !matches!(looked, Err(e) if e.kind() == io::ErrorKind::WouldBlock)
}

/// A pipe, through which a body moves inside the kernel without being copied.
pub struct Pipe {
    entry: PipeWriter,
    exit: PipeReader,
}

impl Pipe {
    pub fn new() -> io::Result<Self> {
        io::pipe().map(|(exit, entry)| Self { entry, exit })
    }

    pub fn fill(&self, from: &TcpStream, most: usize) -> io::Result<usize> {
        splice(from.as_raw_fd(), self.entry.as_raw_fd(), most, 0)
    }

    pub fn drain(&self, to: &TcpStream, length: usize, more_follows: bool) -> io::Result<usize> {
        splice(self.exit.as_raw_fd(), to.as_raw_fd(), length, if more_follows { libc::SPLICE_F_MORE } else { 0 })
    }
}

fn splice(from: RawFd, to: RawFd, most: usize, flags: u32) -> io::Result<usize> {
    // SAFETY: no pointer is passed but empty ones.
    moved(unsafe { libc::splice(from, ptr::null_mut(), to, ptr::null_mut(), most, flags | libc::SPLICE_F_NONBLOCK) })
}
