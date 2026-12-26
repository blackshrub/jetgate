//! What the server asks the kernel for without a ring.
use std::{
    fs::Permissions,
    io::{self, PipeReader, PipeWriter},
    net::{SocketAddr, TcpStream},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::{
            ffi::OsStrExt,
            fs::{FileTypeExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::Path,
    ptr,
};

fn checked(result: i32) -> io::Result<i32> {
    if result < 0 { Err(io::Error::last_os_error()) } else { Ok(result) }
}

fn moved(result: isize) -> io::Result<usize> {
    if result < 0 { Err(io::Error::last_os_error()) } else { Ok(result as usize) }
}

/// Where a server can be reached, the way the kernel reads it.
#[derive(Clone)]
pub struct Address {
    raw: Box<libc::sockaddr_storage>,
    length: u32,
}

impl Address {
    fn new<T>(address: &T, length: usize) -> Self {
        // SAFETY: the storage is plain numbers, for which zeros are valid, and large enough for every kind of address.
        unsafe {
            let mut raw = Box::new(std::mem::zeroed::<libc::sockaddr_storage>());
            ptr::copy_nonoverlapping((&raw const *address).cast::<u8>(), (&raw mut *raw).cast::<u8>(), length);
            Self { raw, length: length as u32 }
        }
    }

    pub fn unix(path: &Path) -> Option<Self> {
        // SAFETY: as above.
        let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        address.sun_family = libc::AF_UNIX as u16;
        let path = path.as_os_str().as_bytes();
        // One byte stays zero.
        address.sun_path.get_mut(..path.len() + 1)?.iter_mut().zip(path).for_each(|(to, &from)| *to = from as libc::c_char);
        Some(Self::new(&address, std::mem::offset_of!(libc::sockaddr_un, sun_path) + path.len() + 1))
    }

    fn family(&self) -> i32 {
        i32::from(self.raw.ss_family)
    }

    pub fn raw(&self) -> (*const libc::sockaddr, u32) {
        ((&raw const *self.raw).cast(), self.length)
    }

    /// The address on its own, for as long as the kernel needs it.
    pub fn copy(&self) -> Box<libc::sockaddr_storage> {
        self.raw.clone()
    }
}

impl From<SocketAddr> for Address {
    fn from(address: SocketAddr) -> Self {
        match address {
            SocketAddr::V4(v4) => {
                let raw = libc::sockaddr_in {
                    sin_family: libc::AF_INET as u16,
                    sin_port: v4.port().to_be(),
                    sin_addr: libc::in_addr { s_addr: u32::from(*v4.ip()).to_be() },
                    sin_zero: [0; 8],
                };
                Self::new(&raw, size_of_val(&raw))
            }
            SocketAddr::V6(v6) => {
                let raw = libc::sockaddr_in6 {
                    sin6_family: libc::AF_INET6 as u16,
                    sin6_port: v6.port().to_be(),
                    sin6_flowinfo: v6.flowinfo(),
                    sin6_addr: libc::in6_addr { s6_addr: v6.ip().octets() },
                    sin6_scope_id: v6.scope_id(),
                };
                Self::new(&raw, size_of_val(&raw))
            }
        }
    }
}

/// A new socket for connections to this address. Nothing that is asked of it directly waits.
pub fn socket(address: &Address) -> io::Result<OwnedFd> {
    let how = libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
    // SAFETY: the call takes no pointer, and the descriptor belongs to nobody else.
    let socket = unsafe { OwnedFd::from_raw_fd(checked(libc::socket(address.family(), how, 0))?) };
    if address.family() != libc::AF_UNIX {
        // Accepted connections inherit this from their listener.
        set(&socket, libc::IPPROTO_TCP, libc::TCP_NODELAY, 1)?;
    }
    Ok(socket)
}

fn set(socket: &impl AsRawFd, level: i32, name: i32, value: i32) -> io::Result<()> {
    // SAFETY: the value has the size that is passed.
    checked(unsafe { libc::setsockopt(socket.as_raw_fd(), level, name, (&raw const value).cast(), 4) }).map(|_| ())
}

/// Sends at once what was held back for more to come.
pub fn uncork(socket: RawFd) {
    let _ = set(&socket, libc::IPPROTO_TCP, libc::TCP_NODELAY, 1);
}

/// The address of this end of a connection.
pub fn own(socket: RawFd) -> io::Result<SocketAddr> {
    // SAFETY: the descriptor stays open for the time of the call, and is not closed by it.
    std::mem::ManuallyDrop::new(unsafe { TcpStream::from_raw_fd(socket) }).local_addr()
}

/// Who is on the other side of a connection.
pub fn peer(socket: RawFd) -> io::Result<SocketAddr> {
    // SAFETY: the descriptor stays open for the time of the call, and is not closed by it.
    std::mem::ManuallyDrop::new(unsafe { TcpStream::from_raw_fd(socket) }).peer_addr()
}

fn listen(address: SocketAddr, is_shared: bool) -> io::Result<OwnedFd> {
    let raw = Address::from(address);
    let socket = socket(&raw)?;
    set(&socket, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
    set(&socket, libc::SOL_SOCKET, libc::SO_REUSEPORT, is_shared.into())?;
    if address.is_ipv6() {
        // IPv4 has listeners of its own.
        set(&socket, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 1)?;
    }
    let (address, length) = raw.raw();
    // SAFETY: the address is as long as it is said to be.
    unsafe {
        checked(libc::bind(socket.as_raw_fd(), address, length))?;
        checked(libc::listen(socket.as_raw_fd(), 4096))?;
    }
    Ok(socket)
}

/// Opens a local socket, once for so many workers. Whatever is left of a server that has ended goes away.
pub fn listeners_at(path: &Path, count: usize) -> io::Result<Vec<OwnedFd>> {
    let is_left = |e: &io::Error| {
        e.kind() == io::ErrorKind::AddrInUse
            && UnixStream::connect(path).is_err()
            && path.metadata().is_ok_and(|about| about.file_type().is_socket())
    };
    let listener = match UnixListener::bind(path) {
        Err(e) if is_left(&e) => std::fs::remove_file(path).and_then(|()| UnixListener::bind(path))?,
        listener => listener?,
    };
    listener.set_nonblocking(true)?;
    // Whoever may use it is decided by the folder it lies in.
    std::fs::set_permissions(path, Permissions::from_mode(0o666))?;
    let first = OwnedFd::from(listener);
    let more = (1..count).map(|_| first.try_clone()).collect::<io::Result<Vec<_>>>()?;
    Ok(std::iter::once(first).chain(more).collect())
}

/// One listener per worker, between which the kernel spreads the connections. Port 0 means any free port.
pub fn listeners(address: SocketAddr, count: usize) -> io::Result<(SocketAddr, Vec<OwnedFd>)> {
    // Another server of ours would share the port without a word, and visitors would find one or the other.
    drop(listen(address, false)?);
    let first = listen(address, true)?;
    let address = own(first.as_raw_fd())?;
    let more = (1..count).map(|_| listen(address, true));
    Ok((address, std::iter::once(Ok(first)).chain(more).collect::<io::Result<_>>()?))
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
pub fn send_start(to: RawFd, bytes: &[u8]) -> io::Result<usize> {
    let flags = libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL | libc::MSG_MORE;
    // SAFETY: the bytes are borrowed for the time of the call.
    moved(unsafe { libc::send(to, bytes.as_ptr().cast(), bytes.len(), flags) })
}

/// Tells the other side that nothing more comes from here, or, with `both`, that nothing is read any more either.
pub fn shut(socket: RawFd, both: bool) {
    // SAFETY: the call takes no pointer.
    unsafe { libc::shutdown(socket, if both { libc::SHUT_RDWR } else { libc::SHUT_WR }) };
}

/// Whether something waits to be received, or the other side has closed.
pub fn more_has_come(from: RawFd) -> bool {
    let mut byte = 0u8;
    // SAFETY: there is room for the one byte that is asked for.
    let looked = moved(unsafe { libc::recv(from, (&raw mut byte).cast(), 1, libc::MSG_PEEK | libc::MSG_DONTWAIT) });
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

    /// Takes something out of a connection, or out of a file at this place.
    pub fn fill(&self, from: RawFd, at: Option<i64>, most: usize) -> io::Result<usize> {
        splice(from, at, self.entry.as_raw_fd(), most, 0)
    }

    pub fn drain(&self, to: RawFd, length: usize, more_follows: bool) -> io::Result<usize> {
        splice(self.exit.as_raw_fd(), None, to, length, if more_follows { libc::SPLICE_F_MORE } else { 0 })
    }
}

fn splice(from: RawFd, mut at: Option<i64>, to: RawFd, most: usize, flags: u32) -> io::Result<usize> {
    let at = at.as_mut().map_or(ptr::null_mut(), |at| &raw mut *at);
    // SAFETY: the place lives until the call has returned, and the other pointer is empty.
    moved(unsafe { libc::splice(from, at, to, ptr::null_mut(), most, flags | libc::SPLICE_F_NONBLOCK) })
}
