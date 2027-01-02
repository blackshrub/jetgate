//! Who the workers are. They open files for visitors, so they should be able to read no more than what visitors may see.
use crate::crew;
use config::model::Config;
use std::{
    collections::BTreeSet,
    ffi::{CStr, CString, OsStr},
    fs::File,
    io, mem,
    os::{
        fd::AsRawFd,
        unix::{ffi::OsStrExt, process::CommandExt},
    },
    path::{Path, PathBuf},
    process::Command,
    ptr,
};

/// Who they become if nobody says it: the first of these that this machine has.
const USUAL: [&str; 3] = ["jetgate", "www-data", "nobody"];
/// What the system calls nobody, for a container without any names.
const NOBODY: u32 = 65534;
/// A number that no user of a machine has: systemd and the distributions keep it free. Whoever has the real or the saved user of a thread may
/// send a signal to it, and the signal meets the whole server, or take its open files from it. Workers often share their user with others, such
/// as the scripts of a PHP-FPM, so these two are somebody else.
const OUT_OF_REACH: u32 = 65531;

#[derive(Clone, Debug, PartialEq)]
pub struct Rights {
    pub name: String,
    user: u32,
    /// The main one first.
    groups: Vec<u32>,
}

/// Users come from the files of this machine, and addresses from its files and name servers.
///
/// Only for the program with the C library of GNU inside. For anything else that library would load parts of the one that the machine has,
/// and two versions of it in one program do not work together.
pub fn settle_names() {
    #[cfg(all(target_env = "gnu", target_feature = "crt-static"))]
    for (what, from) in [(c"passwd", c"files"), (c"group", c"files"), (c"initgroups", c"files"), (c"hosts", c"files dns")] {
        unsafe extern "C" {
            fn __nss_configure_lookup(what: *const libc::c_char, from: *const libc::c_char) -> libc::c_int;
        }
        // SAFETY: both texts end with a zero, the library copies what it keeps, and no other thread runs yet.
        unsafe { __nss_configure_lookup(what.as_ptr(), from.as_ptr()) };
    }
}

/// What a server that starts as root needs of that: ports below 1024, its workers with another user, and files that belong to somebody else.
/// The memory for io_uring counts against a small limit without the last one.
const NEEDED: [u32; 8] = [
    0,  // CHOWN
    1,  // DAC_OVERRIDE
    2,  // DAC_READ_SEARCH
    3,  // FOWNER
    6,  // SETGID
    7,  // SETUID
    10, // NET_BIND_SERVICE
    14, // IPC_LOCK
];

/// Gives up for good what root may do and a web server never does: load modules, look into other programs, mount, change the network or the
/// clock. Neither this process nor one that it starts gets it back. To be called before there are other threads, which each have rights of
/// their own.
pub fn give_up_the_rest() {
    give_up_all_but(&[]);
}

/// The right to go beyond limits. With it, the kernel hands over open files however many others have under way.
pub const RESOURCE: u32 = 24;

/// The same for the process that looks after a server. It needs these as well.
pub fn give_up_all_but(also: &[u32]) {
    // SAFETY: this call only reads.
    if unsafe { libc::geteuid() } == 0 {
        give_up_most_of_root(&[&NEEDED, also].concat());
    }
    // Somebody else gets this only if the service allows no new rights. To demand that here would take the port below 1024 from the next
    // version, which has the right to it from its file.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    crate::calls::refuse();
}

/// Whether nothing that this process starts gets more rights than it has, as `NoNewPrivileges=yes` of systemd says.
pub fn gets_no_new() -> bool {
    // SAFETY: this call only reads.
    unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1 }
}

fn give_up_most_of_root(kept: &[u32]) {
    /// As the kernel wants it, in version 3 with room for 64 of them.
    #[repr(C)]
    struct Head(u32, libc::c_int);
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Half {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    let needed = kept.iter().fold(0, |all, one| all | 1 << one);
    let (mut head, mut halves) = (Head(0x2008_0522, 0), [Half::default(); 2]);
    // SAFETY: the calls get numbers, and what the kernel reads and writes is ours and as long as version 3 says. If one fails, for example
    // because a container has left little to give up, everything stays as it was.
    unsafe {
        libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        for one in (0..64).filter(|one| !kept.contains(one)) {
            libc::prctl(libc::PR_CAPBSET_DROP, one, 0, 0, 0);
        }
        if libc::syscall(libc::SYS_capget, &raw mut head, halves.as_mut_ptr()) == 0 {
            let permitted = halves[0].permitted & needed;
            halves = [Half { effective: permitted, permitted, inheritable: 0 }, Half::default()];
            libc::syscall(libc::SYS_capset, &raw const head, halves.as_ptr());
        }
    }
}

fn checked(result: libc::c_long) -> io::Result<()> {
    if result < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

/// The number of a user and that of its main group.
pub fn user(name: &str) -> Option<(u32, u32)> {
    let text = CString::new(name).ok()?;
    // SAFETY: the name ends with a zero. The answer stays there until the next question, and no other thread asks one.
    let found = unsafe { libc::getpwnam(text.as_ptr()).as_ref() };
    found.map(|found| (found.pw_uid, found.pw_gid)).or_else(|| name.parse().ok().map(|number| (number, number)))
}

/// The main group of the user that the workers become, if the configuration names nobody else.
pub fn usual_group() -> Option<u32> {
    USUAL.iter().find_map(|name| user(name)).map(|(_, group)| group)
}

/// The name of the user that this process is.
pub fn own_name() -> String {
    // SAFETY: this call only reads.
    user_name(unsafe { libc::geteuid() })
}

/// The name of a user, or the number if this machine has no name for it.
pub fn user_name(number: u32) -> String {
    // SAFETY: the name ends with a zero.
    let name = entry(number, |found| unsafe { CStr::from_ptr(found.pw_name) }.to_string_lossy().into_owned());
    name.unwrap_or_else(|| number.to_string())
}

/// The main group of a user, and the folder that is its home.
pub fn home(number: u32) -> Option<(u32, PathBuf)> {
    // SAFETY: the path ends with a zero.
    entry(number, |found| (found.pw_gid, PathBuf::from(OsStr::from_bytes(unsafe { CStr::from_ptr(found.pw_dir) }.to_bytes()))))
}

/// What the machine knows about a user. Its texts are only there as long as `take` runs.
fn entry<T>(number: u32, take: impl FnOnce(&libc::passwd) -> T) -> Option<T> {
    let (mut entry, mut text, mut found) = (mem::MaybeUninit::<libc::passwd>::uninit(), [0; 4096], ptr::null_mut());
    // SAFETY: everything that is written to is ours and as long as it says.
    let result = unsafe { libc::getpwuid_r(number, entry.as_mut_ptr(), text.as_mut_ptr(), text.len(), &raw mut found) };
    // SAFETY: if it was found, it is `entry`, and its texts lie in `text`.
    if result == 0 { unsafe { found.as_ref() }.map(take) } else { None }
}

fn group(name: &str) -> Option<u32> {
    let text = CString::new(name).ok()?;
    // SAFETY: as above.
    let found = unsafe { libc::getgrnam(text.as_ptr()).as_ref() };
    found.map(|found| found.gr_gid).or_else(|| name.parse().ok())
}

/// The name of a group, or the number if this machine has no name for it.
pub fn group_name(number: u32) -> String {
    // SAFETY: as above, and the name ends with a zero.
    let found = unsafe { libc::getgrgid(number).as_ref().map(|found| CStr::from_ptr(found.gr_name)) };
    found.map_or_else(|| number.to_string(), |name| name.to_string_lossy().into_owned())
}

/// The main group of a user, and those that the system knows it to be in too.
fn groups(name: &str, main: u32) -> Vec<u32> {
    let Ok(text) = CString::new(name) else { return vec![main] };
    let (mut all, mut count) = (vec![main; 256], 256);
    // SAFETY: there is room for as many as it is told.
    let is_whole = unsafe { libc::getgrouplist(text.as_ptr(), main, all.as_mut_ptr(), &raw mut count) } >= 0;
    all.truncate(if is_whole { count as usize } else { 1 });
    all
}

impl Rights {
    /// Finds out who the workers become. Nobody else if the server has no more rights than anybody.
    pub fn find(config: &Config) -> Result<Option<Self>, String> {
        // SAFETY: the call takes nothing.
        if unsafe { libc::geteuid() } != 0 {
            return Ok(None);
        }
        let Some((name, own_group)) = &config.user else {
            let usual = USUAL.iter().find_map(|name| Some((*name, user(name)?))).unwrap_or(("nobody", (NOBODY, NOBODY)));
            let (name, (number, main)) = usual;
            let new = Self { name: name.to_owned(), user: number, groups: groups(name, main) };
            // A container may leave the server without the right to become somebody else.
            return Ok(new.is_possible().then_some(new));
        };
        let missing = |what, name| format!("this machine has no {what} \"{name}\". Add it, or write another one behind \"user\"");
        let (number, main) = user(name).ok_or_else(|| missing("user", name))?;
        let main = own_group.as_ref().map_or(Ok(main), |own| group(own).ok_or_else(|| missing("group", own)))?;
        let new = Self { name: name.clone(), user: number, groups: groups(name, main) };
        if number == 0 {
            return Ok(None);
        }
        if !new.is_possible() {
            return Err(format!(
                "jetgate may not become the user {name} here. Give it the capabilities SETUID and SETGID, or take out the line \"user\""
            ));
        }
        Ok(Some(new))
    }

    /// Tries it in a thread that ends right after that.
    fn is_possible(&self) -> bool {
        self.with(|| ()).is_some()
    }

    /// Does this as somebody with these rights.
    pub fn with<T: Send>(&self, what: impl FnOnce() -> T + Send) -> Option<T> {
        crew::with(self, what)
    }

    /// Finds the folders that keep the workers from these, and says what they are called and how to change that. Nothing comes back if
    /// nobody could look.
    pub fn complain(&self, folders: &BTreeSet<PathBuf>) -> Option<Vec<String>> {
        let all = || folders.iter().filter_map(|folder| Some((folder.clone(), closed(folder)?))).collect();
        let found: Vec<_> = self.with(all)?;
        let say = |(folder, part): &(PathBuf, PathBuf)| {
            // The home of somebody holds more than a site.
            let is_home = part.starts_with("/root") || part.parent().is_some_and(|above| above == Path::new("/home"));
            let (folder, part) = (folder.display(), part.display());
            let or = if is_home { String::new() } else { format!(", or let everybody in with: chmod o+x {part}") };
            format!(
                "Nobody can get the files in {folder}: the server opens them as the user {}, who may not enter {part}. Move them to a place \
                 like /srv{or}",
                self.name
            )
        };
        Some(found.iter().map(say).collect())
    }

    /// This folder belongs to that user from now on, and nothing that somebody has put in its place meanwhile.
    pub fn give(&self, folder: &File) -> io::Result<()> {
        let group = self.groups.first().copied().unwrap_or(u32::MAX);
        // SAFETY: an empty name stands for what is open there, and it is open until the call is over.
        checked(i64::from(unsafe { libc::fchownat(folder.as_raw_fd(), c"".as_ptr(), self.user, group, libc::AT_EMPTY_PATH) }))
    }

    /// Makes this thread that user, with all that it asks the kernel for from now on. The others stay who they are, so this goes past the
    /// library of the system, which would change all of them. No other process of that user can end or stop the server by it.
    pub fn take(&self) -> io::Result<()> {
        let (user, main) = (self.user, self.groups.first().copied().unwrap_or(NOBODY));
        // SAFETY: the list is as long as it is said to be, and the kernel copies it.
        unsafe {
            checked(libc::syscall(libc::SYS_setgroups, self.groups.len(), self.groups.as_ptr()))?;
            checked(libc::syscall(libc::SYS_setresgid, main, main, main))?;
            checked(libc::syscall(libc::SYS_setresuid, OUT_OF_REACH, user, OUT_OF_REACH))
                // A container may know only a few numbers.
                .or_else(|_| checked(libc::syscall(libc::SYS_setresuid, user, user, user)))
        }
    }
}

/// A program that a worker starts is that user in every way. Shells would go on as the real one otherwise.
pub fn prepare(program: &mut Command) {
    let be_one = || {
        // SAFETY: the calls take numbers only.
        unsafe {
            let user = libc::geteuid();
            checked(libc::syscall(libc::SYS_setresuid, user, user, user))
        }
    };
    // SAFETY: between the two processes, it only calls the kernel.
    unsafe { program.pre_exec(be_one) };
}

/// The first folder on the way to this one, or itself, that whoever asks may not enter.
pub fn closed(folder: &Path) -> Option<PathBuf> {
    let mut way: Vec<&Path> = folder.ancestors().filter(|part| !part.as_os_str().is_empty()).collect();
    way.reverse();
    way.into_iter().find(|part| !can_enter(part)).map(Path::to_path_buf)
}

/// Whether whoever asks may enter this folder. One that is not there keeps nobody out.
fn can_enter(folder: &Path) -> bool {
    // The kernel has to go through it for that. The call that asks for rights only would answer for the real user.
    !folder.join(".").metadata().is_err_and(|e| e.kind() == io::ErrorKind::PermissionDenied)
}

/// Nobody but its user and its group can change what this process makes from now on, whatever it was started with.
pub fn close_new_files() {
    // SAFETY: the calls take a number only.
    unsafe {
        let before = libc::umask(0o777);
        libc::umask(before | 0o002);
    }
}

/// Whether this is the number of whoever runs this process.
pub fn is_own(user: u32) -> bool {
    // SAFETY: the call takes nothing.
    user == unsafe { libc::geteuid() }
}

/// Who is on the other end of a local socket.
pub fn other_end(socket: &impl std::os::fd::AsRawFd) -> io::Result<libc::ucred> {
    let mut who = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut length = size_of_val(&who) as u32;
    // SAFETY: there is room for the answer, and as much as is said.
    checked(i64::from(unsafe {
        libc::getsockopt(socket.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, ptr::from_mut(&mut who).cast(), &raw mut length)
    }))?;
    Ok(who)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, thread};

    #[test]
    fn strangers_cannot_change_what_is_made() {
        use std::os::unix::fs::PermissionsExt;
        let make = || {
            // SAFETY: the calls take numbers only. From the first one on, this thread has such rules of its own.
            unsafe {
                assert_eq!(libc::unshare(libc::CLONE_FS), 0);
                libc::umask(0o020);
            }
            close_new_files();
            let folder = std::env::temp_dir().join(format!("jetgate-umask-{}", std::process::id()));
            fs::create_dir(&folder).unwrap();
            fs::write(folder.join("file"), "").unwrap();
            let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
            let modes = (mode(&folder), mode(&folder.join("file")));
            fs::remove_dir_all(folder).unwrap();
            modes
        };
        assert_eq!(thread::spawn(make).join().unwrap(), (0o755, 0o644));
    }

    #[test]
    fn only_one_thread_gives_up_its_rights() {
        // SAFETY: this call only reads the effective user ID.
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let nobody = Rights { name: "nobody".into(), user: NOBODY, groups: vec![NOBODY] };
        let secret = std::env::temp_dir().join(format!("jetgate-secret-{}", std::process::id()));
        fs::write(&secret, "x").unwrap();
        fs::set_permissions(&secret, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
        let path = secret.clone();
        assert_eq!(nobody.with(|| fs::read(path).is_ok()), Some(false));
        assert!(fs::read(&secret).is_ok());
        fs::remove_file(secret).unwrap();
    }

    #[test]
    fn nobody_else_with_that_user_reaches_the_thread() {
        // SAFETY: this call only reads.
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let nobody = Rights { name: "nobody".into(), user: NOBODY, groups: vec![NOBODY] };
        let ask = || {
            // SAFETY: the calls take numbers, and there is room for the answer. The child only calls the kernel.
            unsafe {
                let thread = libc::gettid();
                let work = |answer: &mut io::PipeWriter| {
                    let who = NOBODY;
                    libc::syscall(libc::SYS_setresuid, who, who, who);
                    let mut limit = mem::zeroed();
                    let limits = libc::prlimit(thread, libc::RLIMIT_NOFILE, ptr::null(), &raw mut limit);
                    let results = [libc::geteuid() == who, libc::kill(thread, 0) == 0, limits == 0];
                    let _ = io::Write::write_all(answer, &results.map(u8::from));
                };
                crate::net::apart(work).unwrap()
            }
        };
        let as_before = || {
            // SAFETY: the call takes numbers only.
            unsafe { libc::syscall(libc::SYS_setresuid, NOBODY, NOBODY, NOBODY) };
            ask()
        };
        assert_eq!(nobody.with(ask), Some(vec![1, 0, 0]));
        assert_eq!(nobody.with(as_before), Some(vec![1, 1, 1]), "this test sees it");
        let script = "id -u; id -ru";
        let run = |is_prepared| {
            let mut command = Command::new("sh");
            command.args(["-c", script]);
            if is_prepared {
                prepare(&mut command);
            }
            String::from_utf8(command.output().unwrap().stdout).unwrap()
        };
        assert_eq!(nobody.with(|| run(true)).unwrap(), format!("{NOBODY}\n{NOBODY}\n"));
    }

    #[test]
    fn says_which_folder_is_closed() {
        // SAFETY: this call only reads the effective user ID.
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let nobody = Rights { name: "nobody".into(), user: NOBODY, groups: vec![NOBODY] };
        let closed = std::env::temp_dir().join(format!("jetgate-closed-{}", std::process::id()));
        fs::create_dir_all(closed.join("own/www")).unwrap();
        fs::set_permissions(&closed, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        let folders = BTreeSet::from([closed.join("own/www"), "/".into(), "/not/there".into()]);
        let said = nobody.complain(&folders).unwrap();
        assert!(said.len() == 1 && said[0].ends_with(&format!("chmod o+x {}", closed.display())), "{said:?}");
        fs::remove_dir_all(closed).unwrap();
    }

    #[test]
    fn finds_users_by_name_and_number() {
        assert_eq!(user("root"), Some((0, 0)));
        assert_eq!(user("1234"), Some((1234, 1234)));
        assert_eq!(user("no such user here"), None);
        assert_eq!(group("0"), Some(0));
        let config = |name: &str| Config { user: Some((name.to_owned(), None)), ..Config::default() };
        // SAFETY: this call only reads the effective user ID.
        if unsafe { libc::geteuid() } == 0 {
            assert_eq!(Rights::find(&config("root")), Ok(None));
            assert!(Rights::find(&config("no-such-user")).is_err_and(|why| why.contains("no user \"no-such-user\"")));
        }
    }
}
