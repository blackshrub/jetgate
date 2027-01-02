//! What the server asks the kernel for without a ring.
use crate::{datagram, links, rights};
use std::{
    ffi::{CString, c_long},
    fs::File,
    io::{self, PipeReader, PipeWriter, Read, Write},
    net::{IpAddr, SocketAddr, TcpStream},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::{
            ffi::OsStrExt,
            fs::{FileTypeExt, MetadataExt},
            net::{UnixDatagram, UnixStream},
        },
    },
    path::Path,
    ptr,
    sync::OnceLock,
};

/// So many bytes of datagrams may wait for a worker, and as many for the network.
const WAITING: i32 = 4 * 1024 * 1024;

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

impl Default for Address {
    fn default() -> Self {
        // SAFETY: the storage is plain numbers, for which zeros are valid.
        Self { raw: Box::new(unsafe { std::mem::zeroed() }), length: 0 }
    }
}

impl Address {
    fn write<T>(&mut self, address: &T, length: usize) {
        // SAFETY: these are plain numbers too, and the storage is large enough for every kind of address.
        unsafe { ptr::copy_nonoverlapping((&raw const *address).cast::<u8>(), (&raw mut *self.raw).cast::<u8>(), length) };
        self.length = length as u32;
    }

    pub fn unix(path: &Path) -> Option<Self> {
        // SAFETY: as above.
        let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        address.sun_family = libc::AF_UNIX as u16;
        let path = path.as_os_str().as_bytes();
        // One byte stays zero.
        address.sun_path.get_mut(..path.len() + 1)?.iter_mut().zip(path).for_each(|(to, &from)| *to = from as libc::c_char);
        let mut whole = Self::default();
        whole.write(&address, std::mem::offset_of!(libc::sockaddr_un, sun_path) + path.len() + 1);
        Some(whole)
    }

    pub fn family(&self) -> i32 {
        i32::from(self.raw.ss_family)
    }

    /// Puts another address in its place.
    pub fn set(&mut self, address: SocketAddr) {
        match address {
            SocketAddr::V4(v4) => {
                let raw = libc::sockaddr_in {
                    sin_family: libc::AF_INET as u16,
                    sin_port: v4.port().to_be(),
                    sin_addr: libc::in_addr { s_addr: u32::from(*v4.ip()).to_be() },
                    sin_zero: [0; 8],
                };
                self.write(&raw, size_of_val(&raw));
            }
            SocketAddr::V6(v6) => {
                let raw = libc::sockaddr_in6 {
                    sin6_family: libc::AF_INET6 as u16,
                    sin6_port: v6.port().to_be(),
                    sin6_flowinfo: v6.flowinfo(),
                    sin6_addr: libc::in6_addr { s6_addr: v6.ip().octets() },
                    sin6_scope_id: v6.scope_id(),
                };
                self.write(&raw, size_of_val(&raw));
            }
        }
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
        let mut new = Self::default();
        new.set(address);
        new
    }
}

fn open(family: i32, kind: i32) -> io::Result<OwnedFd> {
    let how = kind | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
    // SAFETY: the call takes no pointer, and the descriptor belongs to nobody else.
    Ok(unsafe { OwnedFd::from_raw_fd(checked(libc::socket(family, how, 0))?) })
}

/// A new socket for connections to this address. Nothing that is asked of it directly waits.
pub fn socket(address: &Address) -> io::Result<OwnedFd> {
    let socket = open(address.family(), libc::SOCK_STREAM)?;
    if address.family() != libc::AF_UNIX {
        // Accepted connections inherit this from their listener.
        set(&socket, libc::IPPROTO_TCP, libc::TCP_NODELAY, 1)?;
    }
    Ok(socket)
}

/// A connection to whoever listens behind a name without a file, at once or not at all. If its waiting line is full, this is `WouldBlock`: the
/// kernel itself would wait without an end.
pub fn connect_by_name(name: &str) -> io::Result<UnixStream> {
    // SAFETY: zeros are an address without a name.
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    address.sun_family = libc::AF_UNIX as u16;
    // The zero in front says that there is no file.
    let room = address.sun_path.get_mut(1..=name.len()).ok_or(io::ErrorKind::InvalidInput)?;
    room.iter_mut().zip(name.bytes()).for_each(|(to, from)| *to = from as libc::c_char);
    let length = std::mem::offset_of!(libc::sockaddr_un, sun_path) + 1 + name.len();
    let socket = open(libc::AF_UNIX, libc::SOCK_STREAM)?;
    // SAFETY: the address lives until the call returns, and has at least this length.
    checked(unsafe { libc::connect(socket.as_raw_fd(), (&raw const address).cast(), length as u32) })?;
    let stream = UnixStream::from(socket);
    stream.set_nonblocking(false)?;
    Ok(stream)
}

fn set(socket: &impl AsRawFd, level: i32, name: i32, value: i32) -> io::Result<()> {
    // SAFETY: the value has the size that is passed.
    checked(unsafe { libc::setsockopt(socket.as_raw_fd(), level, name, (&raw const value).cast(), 4) }).map(|_| ())
}

/// Has the kernel find out within two minutes that the other side is gone without a word. A local socket has no use for that.
pub fn keep_alive(socket: RawFd) {
    let _ = set(&socket, libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1);
    for (name, value) in [(libc::TCP_KEEPIDLE, 60), (libc::TCP_KEEPINTVL, 15), (libc::TCP_KEEPCNT, 4)] {
        let _ = set(&socket, libc::IPPROTO_TCP, name, value);
    }
}

/// Has the other side see a broken connection instead of an end as soon as this one is closed. What has not arrived by then is lost. The
/// kernel cannot do this to a local socket, which ends as always.
pub fn reset(socket: RawFd) {
    let at_once = libc::linger { l_onoff: 1, l_linger: 0 };
    // SAFETY: the value has the size that is passed.
    unsafe { libc::setsockopt(socket, libc::SOL_SOCKET, libc::SO_LINGER, (&raw const at_once).cast(), size_of_val(&at_once) as u32) };
}

/// How much of what was sent has not arrived yet. Nothing more will arrive once the connection is gone, and a local socket loses nothing.
pub fn on_its_way(socket: RawFd) -> i32 {
    // SAFETY: the descriptor stays open for the time of the calls, and is not closed by them.
    let stream = std::mem::ManuallyDrop::new(unsafe { TcpStream::from_raw_fd(socket) });
    let mut count = 0;
    // SAFETY: the kernel writes one number there.
    let is_known = stream.peer_addr().is_ok() && unsafe { libc::ioctl(socket, libc::TIOCOUTQ, &raw mut count) } == 0;
    if is_known { count } else { 0 }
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

fn bound(address: SocketAddr, is_shared: bool) -> io::Result<OwnedFd> {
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
    checked(unsafe { libc::bind(socket.as_raw_fd(), address, length) })?;
    Ok(socket)
}

/// Has a connection come from this address of the machine. The kernel chooses the port when it knows the other side: before that, each
/// port could be used only once.
pub fn come_from(socket: &impl AsRawFd, from: IpAddr, to: &Address) -> io::Result<()> {
    let own = Address::from(SocketAddr::new(from, 0));
    if own.family() != to.family() {
        let (own, other) = if from.is_ipv4() { (4, 6) } else { (6, 4) };
        let why = format!("it has an IPv{other} address, and \"app-from\" names an IPv{own} address");
        return Err(io::Error::new(io::ErrorKind::InvalidInput, why));
    }
    let _ = set(socket, libc::IPPROTO_IP, libc::IP_BIND_ADDRESS_NO_PORT, 1);
    let (address, length) = own.raw();
    // SAFETY: the address is as long as it is said to be.
    let bound = checked(unsafe { libc::bind(socket.as_raw_fd(), address, length) });
    bound.map(|_| ()).map_err(|e| match e.kind() {
        kind @ io::ErrorKind::AddrNotAvailable => {
            io::Error::new(kind, format!("this machine does not have the address {from}, which \"app-from\" names"))
        }
        _ => e,
    })
}

/// From now on, others can connect to it.
pub fn listen(socket: &impl AsRawFd) -> io::Result<()> {
    // SAFETY: the call takes no pointer.
    checked(unsafe { libc::listen(socket.as_raw_fd(), 4096) }).map(|_| ())
}

/// Takes a connection that waits already, if there is one.
pub fn accept(socket: &impl AsRawFd) -> Option<RawFd> {
    // SAFETY: without room for an address, the kernel writes none.
    checked(unsafe { libc::accept4(socket.as_raw_fd(), ptr::null_mut(), ptr::null_mut(), libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK) }).ok()
}

/// Does something in a process of its own, and returns what that process writes.
///
/// # Safety
/// Until it ends, the child may only call the kernel: another thread can hold any lock at this moment, also that of the memory.
pub unsafe fn apart(work: impl FnOnce(&mut PipeWriter)) -> io::Result<Vec<u8>> {
    let (mut from, mut to) = io::pipe()?;
    // SAFETY: whoever calls this has promised it.
    let child = checked(unsafe { libc::fork() })?;
    if child == 0 {
        work(&mut to);
        // SAFETY: the call takes a number, and leaves out all that the end of the server would do.
        unsafe { libc::_exit(0) };
    }
    drop(to);
    let mut said = Vec::new();
    let result = from.read_to_end(&mut said);
    // SAFETY: the child is ours, nobody else waits for it, and the kernel need not say how it ended.
    unsafe { libc::waitpid(child, ptr::null_mut(), 0) };
    result.map(|_| said)
}

/// Opens a local socket, for so many workers. Whatever is left of a server that has ended goes away.
pub fn listeners_at(path: &Path, count: usize) -> io::Result<Vec<OwnedFd>> {
    let address = Address::unix(path).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "its path is longer than 107 bytes"))?;
    // The socket is asked itself. At its path there may be another one by now.
    let is_left = |socket: &File| {
        let answer = UnixStream::connect(format!("/proc/self/fd/{}", socket.as_raw_fd()));
        answer.is_err_and(|e| e.kind() == io::ErrorKind::ConnectionRefused)
    };
    let first = match local(&address) {
        Err(e) if e.kind() == io::ErrorKind::AddrInUse && remove_if(path, is_left).unwrap_or(false) => local(&address)?,
        socket => socket?,
    };
    listen(&first)?;
    let more = (1..count).map(|_| first.try_clone()).collect::<io::Result<Vec<_>>>()?;
    Ok(std::iter::once(first).chain(more).collect())
}

/// A local socket that is open to every user from its first moment: who may use it is decided by the folder it lies in. Nothing changes its
/// rights afterwards. That would mean to walk the path once more, and who owns a folder there could have it end at any file.
fn local(address: &Address) -> io::Result<OwnedFd> {
    let socket = socket(address)?;
    let (raw, length) = address.raw();
    // What the rights of new files are without is the same for all threads, so another process gives the socket its path.
    // SAFETY: the child only calls the kernel. The address is as long as it says, and stays until the call is over.
    let said = unsafe {
        apart(|answer| {
            libc::umask(0o111);
            let bound = checked(libc::bind(socket.as_raw_fd(), raw, length));
            let _ = answer.write_all(&[bound.map_or_else(|e| e.raw_os_error().unwrap_or(libc::EIO) as u8, |_| 0)]);
        })
    }?;
    match said[..] {
        [0] => Ok(socket),
        [error] => Err(io::Error::from_raw_os_error(error.into())),
        _ => Err(io::Error::other("the process that opens the socket has ended early")),
    }
}

/// Removes a local socket of this server from its folder.
pub fn remove_socket(path: &Path) {
    let _ = remove_if(path, |socket| socket.metadata().is_ok_and(|about| rights::is_own(about.uid())));
}

/// Removes a local socket if it is meant, and says whether it has done that. The folder is opened only once, so what is removed lies where
/// the one that was looked at does, wherever the path leads by then. Nothing but a socket ever goes.
fn remove_if(path: &Path, is_meant: impl FnOnce(&File) -> bool) -> io::Result<bool> {
    let (Some(folder), Some(name)) = (path.parent(), path.file_name()) else { return Ok(false) };
    let folder = links::way(folder.as_os_str().as_bytes(), None)?;
    let socket = links::open_at(Some(&folder), name.as_bytes(), libc::O_PATH | libc::O_NOFOLLOW)?;
    if !socket.metadata()?.file_type().is_socket() || !is_meant(&socket) {
        return Ok(false);
    }
    let name = CString::new(name.as_bytes())?;
    // SAFETY: the name ends with a zero, and the folder stays open until the call is over.
    checked(unsafe { libc::unlinkat(folder.as_raw_fd(), name.as_ptr(), 0) }).map(|_| true)
}

/// One socket per worker, between which the kernel spreads the connections once they listen. Port 0 means any free port.
/// `is_ours` says that this process has the port already.
pub fn listeners(address: SocketAddr, count: usize, is_ours: bool) -> io::Result<(SocketAddr, Vec<OwnedFd>)> {
    if !is_ours {
        // Another server of ours would share the port without a word, and visitors would find one or the other.
        listen(&bound(address, false)?)?;
    }
    let first = bound(address, true)?;
    let address = own(first.as_raw_fd())?;
    let more = (1..count).map(|_| bound(address, true));
    Ok((address, std::iter::once(Ok(first)).chain(more).collect::<io::Result<_>>()?))
}

/// Opens one more of them at an address that has some, for a worker that has none.
pub fn one_more_listener(address: SocketAddr) -> io::Result<OwnedFd> {
    let socket = bound(address, true)?;
    listen(&socket)?;
    Ok(socket)
}

/// One socket for datagrams per worker, in the order of the workers.
pub fn datagrams(address: SocketAddr, count: usize, is_ours: bool) -> io::Result<Vec<OwnedFd>> {
    if !is_ours {
        // As with the listeners, nobody else may have the port.
        drop(datagram_socket(address, false, true)?);
    }
    let sockets = (0..count).map(|_| datagram_socket(address, true, true)).collect::<io::Result<Vec<_>>>()?;
    if count > 1 {
        steer(&sockets[0], count as u32)?;
    }
    Ok(sockets)
}

/// The same for all that is not QUIC: the kernel finds the worker by the address of the client.
pub fn plain_datagrams(address: SocketAddr, count: usize) -> io::Result<Vec<OwnedFd>> {
    drop(datagram_socket(address, false, false)?);
    (0..count).map(|_| one_more_plain(address)).collect()
}

/// One of those, also at an address that has some.
pub fn one_more_plain(address: SocketAddr) -> io::Result<OwnedFd> {
    datagram_socket(address, true, false)
}

/// A socket for the datagrams of one client, which all go to this address.
pub fn link(address: &Address, from: Option<IpAddr>) -> io::Result<OwnedFd> {
    let socket = open(address.family(), libc::SOCK_DGRAM)?;
    if let Some(from) = from {
        come_from(&socket, from, address)?;
    }
    let _ = set(&socket, libc::SOL_UDP, libc::UDP_GRO, 1);
    widen(&socket);
    let (address, length) = address.raw();
    // SAFETY: the address is as long as it is said to be.
    checked(unsafe { libc::connect(socket.as_raw_fd(), address, length) })?;
    Ok(socket)
}

/// Keeps the port of such a socket, so that nobody else gets it, and has the kernel refuse what still comes there.
pub fn rest(socket: &OwnedFd) -> io::Result<()> {
    // From now on, only what it sends to itself could reach it.
    let address = Address::from(own(socket.as_raw_fd())?);
    let (address, length) = address.raw();
    // SAFETY: the address is as long as it is said to be.
    checked(unsafe { libc::connect(socket.as_raw_fd(), address, length) }).map(|_| ())
}

/// Opens more of them at an address that has some, so that there are this many. Each connection stays where it is: the places of those
/// from before do not change, and the kernel finds them by the same numbers.
pub fn more_datagrams(address: SocketAddr, before: usize, count: usize) -> io::Result<Vec<OwnedFd>> {
    let more = (before..count).map(|_| datagram_socket(address, true, true)).collect::<io::Result<Vec<_>>>()?;
    more.first().map_or(Ok(()), |one| steer(one, count as u32))?;
    Ok(more)
}

/// Asks for as much room as a worker needs. Only an administrator may go beyond the limit of the system.
fn widen(socket: &OwnedFd) {
    for (forced, asked) in [(libc::SO_RCVBUFFORCE, libc::SO_RCVBUF), (libc::SO_SNDBUFFORCE, libc::SO_SNDBUF)] {
        let _ = set(socket, libc::SOL_SOCKET, forced, WAITING).or_else(|_| set(socket, libc::SOL_SOCKET, asked, WAITING));
    }
}

/// Both ends of a way on which one server passes datagrams on to another one.
pub fn way() -> io::Result<(OwnedFd, OwnedFd)> {
    let (one, other) = UnixDatagram::pair()?;
    one.set_nonblocking(true)?;
    other.set_nonblocking(true)?;
    let (one, other) = (OwnedFd::from(one), OwnedFd::from(other));
    widen(&one);
    widen(&other);
    Ok((one, other))
}

fn datagram_socket(address: SocketAddr, is_shared: bool, is_quic: bool) -> io::Result<OwnedFd> {
    let raw = Address::from(address);
    let socket = open(raw.family(), libc::SOCK_DGRAM)?;
    set(&socket, libc::SOL_SOCKET, libc::SO_REUSEPORT, is_shared.into())?;
    let is_any = address.ip().is_unspecified();
    let options: &[(i32, i32, i32)] = if address.is_ipv4() {
        &[(libc::IPPROTO_IP, libc::IP_PKTINFO, is_any as i32)]
    } else {
        &[(libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 1), (libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, is_any as i32)]
    };
    // Paths that cannot take a datagram should lose it: QUIC finds out by itself how long one may be, and marks all it sends.
    let of_quic: &[(i32, i32, i32)] = if !is_quic {
        &[]
    } else if address.is_ipv4() {
        &[
            (libc::IPPROTO_IP, libc::IP_MTU_DISCOVER, libc::IP_PMTUDISC_PROBE),
            (libc::IPPROTO_IP, libc::IP_TOS, datagram::USUAL_MARK as i32),
            (libc::IPPROTO_IP, libc::IP_RECVTOS, 1),
        ]
    } else {
        &[
            (libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER, libc::IPV6_PMTUDISC_PROBE),
            (libc::IPPROTO_IPV6, libc::IPV6_TCLASS, datagram::USUAL_MARK as i32),
            (libc::IPPROTO_IPV6, libc::IPV6_RECVTCLASS, 1),
        ]
    };
    options.iter().chain(of_quic).try_for_each(|&(level, name, value)| set(&socket, level, name, value))?;
    // Saves work where the kernel can do it.
    let _ = set(&socket, libc::SOL_UDP, libc::UDP_GRO, 1);
    widen(&socket);
    let (address, length) = raw.raw();
    // SAFETY: the address is as long as it is said to be.
    checked(unsafe { libc::bind(socket.as_raw_fd(), address, length) })?;
    Ok(socket)
}

/// Has the kernel give each datagram to the worker that knows its connection, also when the client has a new address. The connection ids
/// that we give out begin with the number of the worker and have 12 bytes. New clients make up ids, mostly of another length, and four
/// random bytes spread them evenly: with one byte, some of 96 workers would get half as many again as the others.
fn steer(socket: &OwnedFd, count: u32) -> io::Result<()> {
    let load = |size, at| (libc::BPF_LD | size | libc::BPF_ABS, 0, 0, at);
    let program = [
        load(libc::BPF_B, 0),
        // The first packets of a connection say how long the id is, the others have nothing between it and the first byte.
        (libc::BPF_JMP | libc::BPF_JGE | libc::BPF_K, 0, 4, 0x80),
        load(libc::BPF_B, 5),
        (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, 0, 4, 12),
        load(libc::BPF_B, 6),
        (libc::BPF_JMP | libc::BPF_JA, 0, 0, 3),
        load(libc::BPF_B, 1),
        (libc::BPF_JMP | libc::BPF_JA, 0, 0, 1),
        load(libc::BPF_W, 6),
        (libc::BPF_ALU | libc::BPF_MOD | libc::BPF_K, 0, 0, count),
        (libc::BPF_RET | libc::BPF_A, 0, 0, 0),
    ];
    let mut program = program.map(|(code, jt, jf, k)| libc::sock_filter { code: code as u16, jt, jf, k });
    let program = libc::sock_fprog { len: program.len() as u16, filter: program.as_mut_ptr() };
    let (value, length) = ((&raw const program).cast(), size_of_val(&program) as u32);
    // SAFETY: the kernel copies the program during the call.
    checked(unsafe { libc::setsockopt(socket.as_raw_fd(), libc::SOL_SOCKET, libc::SO_ATTACH_REUSEPORT_CBPF, value, length) }).map(|_| ())
}

/// A copy with a number that stays free once it is closed. The kernel gives everybody the lowest free one, but some tests hold more than a
/// thousand, so this one is close to the end. Each test that wants one has a `place` of its own.
#[cfg(test)]
pub fn far_copy(of: &impl AsRawFd, place: i32) -> i32 {
    expect_connections(0);
    let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: the first call gets a valid struct, the second one only makes a new descriptor.
    let (first, copy) = unsafe {
        assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit), 0);
        let first = limit.rlim_cur.min(100_000) as i32 - 100 * place;
        (first, libc::fcntl(of.as_raw_fd(), libc::F_DUPFD_CLOEXEC, first))
    };
    assert!((first..first + 100).contains(&copy), "{copy} instead of {first}");
    copy
}

/// Allows as many open files as the system lets this process ask for, and says how many that are.
pub fn allow_files() -> usize {
    let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: both calls get a valid struct. If they fail, the limit stays as it was.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit) == 0 {
            limit.rlim_cur = limit.rlim_max;
            libc::setrlimit(libc::RLIMIT_NOFILE, &raw const limit);
        }
    }
    limit.rlim_cur as usize
}

/// Allows as many open connections as the system lets this process ask for, and makes room for this many of them. Once there
/// are several threads, all of them have to wait for up to a tenth of a second whenever the kernel makes more room, just when
/// many visitors come at once.
pub fn expect_connections(count: usize) {
    let last = count.min(allow_files()).saturating_sub(1) as libc::c_int;
    if let Ok((any, _)) = io::pipe()
        // SAFETY: the call takes no pointer, and what it opens belongs to nobody else.
        && let copy @ 0.. = unsafe { libc::fcntl(any.as_raw_fd(), libc::F_DUPFD_CLOEXEC, last) }
    {
        // The room stays.
        // SAFETY: it was just opened, and nobody else has it.
        drop(unsafe { OwnedFd::from_raw_fd(copy) });
    }
}

/// The processor cores this process may use. It has to be asked before any thread stays on one of them.
pub fn cores() -> &'static [usize] {
    static CORES: OnceLock<Vec<usize>> = OnceLock::new();
    // SAFETY: the set is plain numbers, for which zeros are valid, and its real size is passed.
    CORES.get_or_init(|| unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::sched_getaffinity(0, size_of_val(&set), &raw mut set);
        (0..libc::CPU_SETSIZE as usize).filter(|&core| libc::CPU_ISSET(core, &set)).collect()
    })
}

/// How many workers there are without a line `workers`: one for each core, but no more than may run at once in this container or service.
pub fn usual_workers() -> usize {
    let groups = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    cores().len().min(allowed(Path::new("/sys/fs/cgroup"), &groups).unwrap_or(usize::MAX)).max(1)
}

/// The cores that `docker run --cpus` or systemd's `CPUQuota=` leave to this group, and to those it is a part of.
fn allowed(root: &Path, groups: &str) -> Option<usize> {
    // Version 1 of the control groups has no such line, and then nothing is known of a limit.
    let own = groups.lines().find_map(|line| line.strip_prefix("0::/"))?;
    let limit = |folder: &Path| {
        let text = std::fs::read_to_string(folder.join("cpu.max")).ok()?;
        let (time, of) = text.trim().split_once(' ')?;
        // Without a limit it says `max`.
        Some(time.parse::<u64>().ok()?.div_ceil(of.parse::<u64>().ok()?.max(1)).max(1) as usize)
    };
    root.join(own).ancestors().take_while(|folder| folder.starts_with(root)).filter_map(limit).min()
}

/// Keeps this thread on these cores. A thread begins on those of the one that has started it.
pub fn stay_on(cores: &[usize]) {
    // SAFETY: as above. If it fails, the scheduler goes on choosing.
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        cores.iter().for_each(|&core| libc::CPU_SET(core, &mut set));
        libc::sched_setaffinity(0, size_of_val(&set), &raw const set);
    }
}

/// Gives back what the start has needed of the program and of the stack of its first thread.
pub fn forget_start() {
    // SAFETY: the calls take no pointers.
    if unsafe { libc::gettid() == libc::getpid() } {
        forget_stack();
    }
    // At the end, or what was needed until here would come back at once.
    forget_code();
}

/// So many bytes the other end has taken since this connection began, as far as the kernel says that.
pub fn taken(descriptor: RawFd) -> u64 {
    /// The place of `tcpi_bytes_acked` in `tcp_info`, in pieces of eight bytes.
    const PLACE: usize = 15;
    let mut info = [0_u64; PLACE + 1];
    let mut size = size_of_val(&info) as libc::socklen_t;
    // SAFETY: the kernel writes no more than this size into it.
    unsafe { libc::getsockopt(descriptor, libc::IPPROTO_TCP, libc::TCP_INFO, (&raw mut info).cast(), &raw mut size) };
    info[PLACE]
}

/// How many bytes a page of memory has. Zero if the system does not say.
pub fn page_size() -> usize {
    // SAFETY: the call takes no pointers.
    usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap_or(0)
}

/// The stack of a worker. Said here, because a variable of the environment changes the usual size.
pub const STACK: usize = 2 << 20;

/// Gives back what this thread has needed of its stack for calls that are over. Only for the first thread and for the workers with their
/// `STACK`: the others may have something else right below it.
#[inline(never)]
pub fn forget_stack() {
    /// More than anything here ever needs, and far less than `STACK`. The kernel keeps far more free below that of the first thread.
    const DEEPEST: usize = 256 * 1024;
    let here = 0_u8;
    if let page @ 1.. = page_size() {
        // One page stays, for the call itself.
        let end = (&raw const here).map_addr(|address| (address & !(page - 1)) - page);
        // SAFETY: everything that is in use on this stack lies above. What was never used there makes the call fail in the end, but the
        // rest is given back.
        unsafe { libc::madvise(end.map_addr(|address| address - DEEPEST).cast_mut().cast(), DEEPEST, libc::MADV_DONTNEED) };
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
        // Linker symbols bound a range of addresses, not a single allocation.
        if let Some(length) = end.addr().checked_sub(start.addr()).filter(|n| *n > 0) {
            libc::madvise(start.cast_mut().cast(), length, libc::MADV_DONTNEED);
        }
    }
}

// libc lets a thread be cancelled in the middle of the next three, and pays for that with two locked instructions at each call as soon as
// there is more than one thread. Nobody is cancelled here, so they go to the kernel without that.

/// As `recv`.
///
/// # Safety
/// There must be room for this much.
pub unsafe fn take(from: RawFd, start: *mut u8, room: usize, flags: i32) -> isize {
    let nobody = ptr::null_mut::<u8>();
    // SAFETY: as the caller says, and the kernel is asked for no address.
    unsafe { libc::syscall(libc::SYS_recvfrom, c_long::from(from), start, room, c_long::from(flags), nobody, nobody) as isize }
}

/// As `send`.
///
/// # Safety
/// So many bytes must lie there.
pub unsafe fn give(to: RawFd, start: *const u8, length: usize, flags: i32) -> isize {
    // SAFETY: as the caller says, and there is no address.
    unsafe { libc::syscall(libc::SYS_sendto, c_long::from(to), start, length, c_long::from(flags), ptr::null::<u8>(), 0usize) as isize }
}

/// As `epoll_wait`.
pub fn events(epoll: RawFd, events: &mut [libc::epoll_event], time: i32) -> isize {
    let (room, no_mask) = (events.len() as c_long, ptr::null::<u8>());
    // SAFETY: there is room for so many events, and no signals to hold back.
    unsafe {
        libc::syscall(libc::SYS_epoll_pwait, c_long::from(epoll), events.as_mut_ptr(), room, c_long::from(time), no_mask, 0usize) as isize
    }
}

/// Sends what the socket takes at once, and tells the kernel that more follows.
pub fn send_start(to: RawFd, bytes: &[u8]) -> io::Result<usize> {
    let flags = libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL | libc::MSG_MORE;
    // SAFETY: the bytes are borrowed for the time of the call.
    moved(unsafe { give(to, bytes.as_ptr(), bytes.len(), flags) })
}

/// Sends a part of a file without taking it out of the kernel. Returns how much has left.
pub fn send_file(to: RawFd, file: RawFd, at: u64, most: usize) -> io::Result<usize> {
    let mut at = at as libc::off_t;
    // SAFETY: the place lives until the call has returned.
    moved(unsafe { libc::sendfile(to, file, &raw mut at, most) })
}

/// A file without a place, whose pages lie in memory.
pub fn memory_file() -> io::Result<File> {
    // Something behind the zero keeps this name apart from the texts of the program, of which nothing else is needed here.
    const NAME: &[u8] = b"page\0.";
    // SAFETY: the name ends with a zero, and nobody else has the number that comes back.
    unsafe { checked(libc::memfd_create(NAME.as_ptr().cast(), libc::MFD_CLOEXEC)).map(|descriptor| File::from_raw_fd(descriptor)) }
}

/// Tells the other side that nothing more comes from here, or, with `both`, that nothing is read any more either.
pub fn shut(socket: RawFd, both: bool) {
    // SAFETY: the call takes no pointer.
    unsafe { libc::shutdown(socket, if both { libc::SHUT_RDWR } else { libc::SHUT_WR }) };
}

/// Receives what has come, at most this much. Returns how much that is.
pub fn receive(from: RawFd, text: &mut Vec<u8>, most: usize) -> io::Result<usize> {
    text.clear();
    text.reserve(most);
    // SAFETY: there is room for this much.
    let count = moved(unsafe { take(from, text.as_mut_ptr(), most, libc::MSG_DONTWAIT) })?;
    // SAFETY: the kernel has written these bytes.
    unsafe { text.set_len(count) };
    Ok(count)
}

/// Whether a connection is over in both directions, or broken.
pub fn is_broken(socket: RawFd) -> bool {
    let mut look = libc::pollfd { fd: socket, events: 0, revents: 0 };
    // SAFETY: the kernel writes only into this one, and does not wait.
    let found = unsafe { libc::poll(&raw mut look, 1, 0) };
    found > 0 && look.revents & (libc::POLLERR | libc::POLLHUP) != 0
}

/// Whether something waits to be received, or the other side has closed.
pub fn more_has_come(from: RawFd) -> bool {
    let mut byte = 0u8;
    // SAFETY: there is room for the one byte that is asked for.
    let looked = moved(unsafe { take(from, &raw mut byte, 1, libc::MSG_PEEK | libc::MSG_DONTWAIT) });
    !matches!(looked, Err(e) if e.kind() == io::ErrorKind::WouldBlock)
}

/// Confirms at once what has come. Until something is sent again, the kernel does the same with all that follows.
pub fn confirm(socket: RawFd) {
    let _ = set(&socket, libc::IPPROTO_TCP, libc::TCP_QUICKACK, 1);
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

    /// Takes something out of a connection.
    pub fn fill(&self, from: RawFd, most: usize) -> io::Result<usize> {
        splice(from, self.entry.as_raw_fd(), most, 0)
    }

    pub fn drain(&self, to: RawFd, length: usize, more_follows: bool) -> io::Result<usize> {
        splice(self.exit.as_raw_fd(), to, length, if more_follows { libc::SPLICE_F_MORE } else { 0 })
    }

    /// Takes this much out of it into memory. All of it has to be in there already.
    pub fn take(&self, length: usize, into: &mut Vec<u8>) -> io::Result<()> {
        Read::take(&self.exit, length as u64).read_to_end(into).map(|_| ())
    }
}

fn splice(from: RawFd, to: RawFd, most: usize, flags: u32) -> io::Result<usize> {
    // SAFETY: both pointers are empty.
    moved(unsafe { libc::splice(from, ptr::null_mut(), to, ptr::null_mut(), most, flags | libc::SPLICE_F_NONBLOCK) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        net::UdpSocket,
        os::unix::{
            fs::{lchown, symlink},
            net::UnixListener,
        },
        thread,
        time::Duration,
    };

    #[test]
    fn a_local_socket_has_its_rights_from_the_first_moment() {
        let folder = std::env::temp_dir().join(format!("jetgate-local-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        let (name, path) = (CString::new(folder.as_os_str().as_bytes()).unwrap(), folder.join("door.sock"));
        // SAFETY: the name ends with a zero, and nobody else has the descriptor.
        let mut news = unsafe {
            let news = libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC);
            assert!(libc::inotify_add_watch(news, name.as_ptr(), libc::IN_ATTRIB) > 0);
            File::from_raw_fd(news)
        };
        let sockets = listeners_at(&path, 3).unwrap();
        assert_eq!((sockets.len(), fs::symlink_metadata(&path).unwrap().mode() & 0o7777), (3, 0o666));
        // A change would be news, and somebody could lead it to another file.
        assert_eq!(news.read(&mut [0; 1024]).unwrap_err().kind(), io::ErrorKind::WouldBlock);
        UnixStream::connect(&path).unwrap();
        assert_eq!(listeners_at(&path, 1).unwrap_err().kind(), io::ErrorKind::AddrInUse);
        // What a server has left behind goes, and a new one takes its place.
        drop(sockets);
        assert!(path.exists());
        // A process that a test beside this one starts holds the sockets for a moment too.
        let again = (0..500).find_map(|_| listeners_at(&path, 1).map_err(|_| thread::sleep(Duration::from_millis(10))).ok());
        drop(again.expect("the place of a socket that nobody holds"));
        remove_socket(&path);
        assert!(!path.exists());
        let far = folder.join("x".repeat(108));
        assert!(listeners_at(&far, 1).unwrap_err().to_string().contains("107 bytes"));
        fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn only_a_socket_of_its_own_is_removed() {
        let folder = std::env::temp_dir().join(format!("jetgate-own-{}", std::process::id()));
        fs::create_dir_all(folder.join("other")).unwrap();
        let (path, other) = (folder.join("door.sock"), folder.join("other/door.sock"));
        fs::write(&path, "a file").unwrap();
        remove_socket(&path);
        assert_eq!(listeners_at(&path, 1).unwrap_err().kind(), io::ErrorKind::AddrInUse);
        assert_eq!(fs::read(&path).unwrap(), b"a file");
        fs::remove_file(&path).unwrap();
        let _listener = UnixListener::bind(&other).unwrap();
        symlink(&other, &path).unwrap();
        remove_socket(&path);
        assert_eq!(listeners_at(&path, 1).unwrap_err().kind(), io::ErrorKind::AddrInUse);
        assert!(path.is_symlink() && other.exists());
        if rights::is_own(0) {
            lchown(&other, Some(4321), Some(4321)).unwrap();
            remove_socket(&other);
            assert!(other.exists());
        }
        fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn datagrams_go_where_their_connection_is_and_new_clients_everywhere() {
        const WORKERS: usize = 96;
        // A test beside this one can take a port between the moment when it is free again and the first socket here.
        let on_a_free_port = |_| {
            let address = UdpSocket::bind("127.0.0.1:0").and_then(|free| free.local_addr()).unwrap();
            match datagrams(address, WORKERS, false) {
                Err(e) if e.kind() == io::ErrorKind::AddrInUse => None,
                sockets => Some((address, sockets.unwrap())),
            }
        };
        let (address, sockets) = (0..20).find_map(on_a_free_port).expect("a free port");
        let sockets: Vec<UdpSocket> = sockets.into_iter().map(UdpSocket::from).collect();
        sockets.iter().for_each(|socket| socket.set_nonblocking(true).unwrap());
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        let count = |socket: &UdpSocket| std::iter::from_fn(|| socket.recv(&mut [0; 64]).ok()).count();
        let came = || -> Vec<usize> { sockets.iter().map(count).collect() };
        for worker in 0..WORKERS as u8 {
            let long = [&[0xc0, 0, 0, 0, 1, 12, worker][..], &[9; 40]].concat();
            let short = [&[0x40, worker][..], &[9; 40]].concat();
            client.send_to(&long, address).unwrap();
            client.send_to(&short, address).unwrap();
        }
        assert_eq!(came(), [2; WORKERS]);
        let mut random = 0x9e37_79b9_7f4a_7c15_u64;
        for number in 0..WORKERS * 100 {
            random = random.wrapping_mul(0xd134_2543_de82_ef95).wrapping_add(1);
            let id = (random ^ random >> 32).to_be_bytes();
            client.send_to(&[&[0xc0, 0, 0, 0, 1, 8][..], &id, &[9; 40]].concat(), address).unwrap();
            if number % 100 == 0 {
                // Too short for any id. It harms nobody.
                client.send_to(&[0xc0; 3], address).unwrap();
            }
        }
        let came = came();
        // Up to 64 workers got 3 of 256 new clients once, and the others 2.
        let (first, others) = came[1..].split_at(63);
        let mean = |some: &[usize]| some.iter().sum::<usize>() / some.len();
        assert!((95..=105).contains(&mean(first)) && (95..=105).contains(&mean(others)), "{came:?}");
    }

    #[test]
    fn the_smallest_limit_around_a_group_counts() {
        let root = std::env::temp_dir().join(format!("jetgate-cores-{}", std::process::id()));
        let own = root.join("shop.slice/web.service");
        fs::create_dir_all(&own).unwrap();
        let limit = |folder: &Path, text: &str| fs::write(folder.join("cpu.max"), text).unwrap();
        limit(&own, "max 100000\n");
        let groups = "12:cpuset:/elsewhere\n0::/shop.slice/web.service\n";
        assert_eq!(allowed(&root, groups), None);
        limit(&own, "250000 100000\n");
        assert_eq!(allowed(&root, groups), Some(3), "a part of a core is worth a worker");
        limit(own.parent().unwrap(), "50000 100000\n");
        assert_eq!(allowed(&root, groups), Some(1));
        // In a container its own group is the top, and a path of the machine leads nowhere.
        limit(&root, "200000 100000\n");
        assert_eq!((allowed(&root, "0::/\n"), allowed(&root, "0::/docker/1234\n")), (Some(2), Some(2)));
        assert_eq!(allowed(&root, "4:cpu,cpuacct:/docker/1234\n"), None);
        fs::remove_dir_all(root).unwrap();
    }
}
