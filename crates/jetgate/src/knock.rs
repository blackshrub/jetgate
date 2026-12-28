//! Opens the sockets of the applications for `jetgate check`, as the user that the workers become. The kernel gives the answer, so a list
//! of users on a socket counts, and so does each folder on the way.
use crate::{
    net::{self, Address},
    rights::{self, Rights},
};
use config::model::{self, Config};
use std::{
    collections::BTreeSet,
    fs,
    io::{self, ErrorKind, Read, Write},
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::Path,
    ptr,
};

/// So many seconds are enough for all sockets together.
const LIMIT: u32 = 2;

/// Says which sockets of the configuration are missing, which nobody answers, and which the workers may not open. Only root can try that.
pub fn complain(config: &Config, rights: Option<&Rights>) -> Vec<String> {
    let members = config.groups.iter().flat_map(|group| &group.members).filter(|member| !member.down);
    let paths: BTreeSet<&Path> = members
        .filter_map(|member| match &member.address {
            model::Address::Unix(path) => Some(&**path),
            _ => None,
        })
        .collect();
    if paths.is_empty() || !rights::is_own(0) {
        return Vec::new();
    }
    let addresses: Vec<_> = paths.iter().map(|path| Address::unix(path)).collect();
    let mut answers = knock(&addresses, rights).unwrap_or_default().into_iter();
    let say = |path: &Path| Some(format!("unix:{}: {}", path.display(), trouble(path, answers.next(), rights)?));
    paths.into_iter().filter_map(say).collect()
}

/// Connects to each of them in a process of its own, and sends nothing. The numbers of the errors come back, zero for none. If a path leads
/// to a file system that does not answer, those from there on are missing.
fn knock(addresses: &[Option<Address>], rights: Option<&Rights>) -> io::Result<Vec<u8>> {
    let (mut from, mut to) = io::pipe()?;
    // SAFETY: until it ends, the child only calls the kernel, so it needs no lock that another thread holds at this moment.
    let child = unsafe { libc::fork() };
    if child < 0 {
        return Err(io::Error::last_os_error());
    }
    if child == 0 {
        // SAFETY: the call takes a number. After this time the kernel ends the child, whatever it waits for.
        unsafe { libc::alarm(LIMIT) };
        if rights.is_none_or(|rights| rights.take().is_ok()) {
            for address in addresses {
                let _ = to.write_all(&[connect(address.as_ref())]);
            }
        }
        // SAFETY: the call takes a number, and leaves out all that the end of the server would do.
        unsafe { libc::_exit(0) };
    }
    drop(to);
    let mut answers = Vec::new();
    let result = from.read_to_end(&mut answers);
    // SAFETY: the child is ours, nobody else waits for it, and the kernel need not say how it ended.
    unsafe { libc::waitpid(child, ptr::null_mut(), 0) };
    result.map(|_| answers)
}

/// The number of the error, or zero.
fn connect(address: Option<&Address>) -> u8 {
    let Some(address) = address else { return libc::ENAMETOOLONG as u8 };
    let result = net::socket(address).and_then(|socket| {
        let (raw, length) = address.raw();
        // SAFETY: the address is as long as it says, and stays until the call is over.
        if unsafe { libc::connect(socket.as_raw_fd(), raw, length) } < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    });
    result.err().map_or(0, |e| e.raw_os_error().unwrap_or(libc::EIO) as u8)
}

/// What somebody should know about this socket, and what to do. Nothing if all is well.
fn trouble(path: &Path, answer: Option<u8>, rights: Option<&Rights>) -> Option<String> {
    let Some(number) = answer else {
        return Some(format!("jetgate could not find out within {LIMIT} seconds whether the server may open this socket"));
    };
    let error = io::Error::from_raw_os_error(number.into());
    match (error.kind(), rights) {
        _ if number == 0 => None,
        // Its queue is full at this moment, so somebody listens, and the user may open it.
        (ErrorKind::WouldBlock, _) => None,
        (ErrorKind::NotFound, _) => Some("there is no such socket. Start the application, or correct the path".to_owned()),
        (ErrorKind::ConnectionRefused, _) => Some("nobody listens there. Start the application, or correct the path".to_owned()),
        (ErrorKind::PermissionDenied, Some(rights)) => closed(path, rights),
        _ => Some(format!("it cannot be reached: {error}")),
    }
}

/// Who the server is, who owns what is closed to it, and what opens it.
fn closed(path: &Path, rights: &Rights) -> Option<String> {
    let who = &rights.name;
    // The socket may be open, and a folder on the way closed.
    let folder = rights.with(|| rights::closed(path.parent()?)).flatten();
    let about = fs::metadata(folder.as_deref().unwrap_or(path)).ok()?;
    let (mode, group) = (about.mode(), rights::group_name(about.gid()));
    let letters: String = (0..9).map(|at| if mode & (0o400 >> at) == 0 { '-' } else { ['r', 'w', 'x'][at % 3] }).collect();
    let (what, needed) = folder.as_ref().map_or(("open this socket".to_owned(), 0o020), |it| (format!("enter {}", it.display()), 0o010));
    let cure = if mode & needed != 0 && about.gid() != 0 {
        format!("Type: usermod --append --groups {group} {who} && jetgate restart")
    } else if let Some(folder) = folder {
        format!("Let every user enter it: chmod o+x {}", folder.display())
    } else {
        // PHP-FPM does not start if this machine has no user of a name in its list.
        let others = ["apache", "nginx"].into_iter().filter(|name| rights::user(name).is_some());
        let users: Vec<&str> = others.chain([who.as_str()]).collect();
        format!(
            "The application has to allow it. For PHP-FPM, write \"listen.acl_users = {}\" in the file of its pool, such as \
             /etc/php-fpm.d/www.conf, and restart PHP-FPM",
            users.join(",")
        )
    };
    Some(format!("the server runs as the user {who}, who may not {what} ({letters} {} {group}). {cure}", rights::user_name(about.uid())))
}
