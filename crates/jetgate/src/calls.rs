//! Which calls the kernel refuses to the server. Whoever takes over a web server looks for a hole in the kernel next, and most of those lie
//! in calls that a web server never makes.
use std::{io, mem::offset_of};

/// What the kernel calls the architecture of this program.
#[cfg(target_arch = "x86_64")]
const OWN: u32 = 0xC000_003E;
#[cfg(target_arch = "aarch64")]
const OWN: u32 = 0xC000_00B7;
/// The numbers of x32 have this bit, a second way to every call.
#[cfg(target_arch = "x86_64")]
const X32: u32 = 0x4000_0000;

/// Goes up with every change of the rules. A call that is taken off the list stays refused until the server has been stopped and started:
/// after a restart, the filter from before still holds.
const VERSION: i32 = 1;
/// An option of `prctl` that the kernel does not have. The filter answers it with an error: `ANSWER` and its version.
const QUESTION: i32 = 0x6a65_7467;
const ANSWER: i32 = 100;

const NEVER: &[libc::c_long] = &[
    // Namespaces, mounts and other root folders.
    libc::SYS_unshare,
    libc::SYS_setns,
    libc::SYS_mount,
    libc::SYS_umount2,
    libc::SYS_pivot_root,
    libc::SYS_chroot,
    libc::SYS_fsopen,
    libc::SYS_fsconfig,
    libc::SYS_fsmount,
    libc::SYS_fspick,
    libc::SYS_move_mount,
    libc::SYS_open_tree,
    libc::SYS_mount_setattr,
    // `open_tree_attr`, for which the crate has no name.
    467,
    libc::SYS_open_by_handle_at,
    // Other programs.
    libc::SYS_ptrace,
    libc::SYS_process_vm_readv,
    libc::SYS_process_vm_writev,
    libc::SYS_kcmp,
    libc::SYS_pidfd_getfd,
    // Parts of the kernel that had many holes.
    libc::SYS_bpf,
    libc::SYS_perf_event_open,
    libc::SYS_userfaultfd,
    libc::SYS_keyctl,
    libc::SYS_add_key,
    libc::SYS_request_key,
    libc::SYS_nfsservctl,
    libc::SYS_fanotify_init,
    // Another kernel, or more of it.
    libc::SYS_init_module,
    libc::SYS_finit_module,
    libc::SYS_delete_module,
    libc::SYS_kexec_load,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_kexec_file_load,
    // The crate does not know its name together with musl.
    #[cfg(target_arch = "aarch64")]
    294,
    // The whole machine.
    libc::SYS_swapon,
    libc::SYS_swapoff,
    libc::SYS_reboot,
    libc::SYS_acct,
    libc::SYS_quotactl,
    libc::SYS_quotactl_fd,
    libc::SYS_settimeofday,
    libc::SYS_clock_settime,
    libc::SYS_clock_adjtime,
    libc::SYS_adjtimex,
    libc::SYS_sethostname,
    libc::SYS_setdomainname,
    libc::SYS_syslog,
    libc::SYS_vhangup,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_iopl,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_ioperm,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_modify_ldt,
];

/// The server and the programs that it starts reach others in these ways. The other kinds of sockets had many holes, and hardly anybody has
/// ever needed them here. `io_uring` opens them too, and a filter does not see that.
const SOCKETS: [i32; 4] = [libc::AF_UNIX, libc::AF_INET, libc::AF_INET6, libc::AF_NETLINK];

/// `clone` starts threads and programs, and with one of these also namespaces.
const NAMESPACES: i32 = libc::CLONE_NEWNS
    | libc::CLONE_NEWCGROUP
    | libc::CLONE_NEWUTS
    | libc::CLONE_NEWIPC
    | libc::CLONE_NEWUSER
    | libc::CLONE_NEWPID
    | libc::CLONE_NEWNET;

/// The program for the kernel, which runs it before every call.
fn rules() -> Vec<libc::sock_filter> {
    const ALLOWED: u32 = libc::SECCOMP_RET_ALLOW;
    let error = |number: i32| libc::SECCOMP_RET_ERRNO | number as u32;
    let refused = error(libc::EPERM);
    let load = |at: usize| (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0, at as u32);
    let end = |answer| (libc::BPF_RET | libc::BPF_K, 0, 0, answer);
    // The two numbers say how many steps to leave out: if it is so, and if not.
    let is = |value, yes, no| (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, yes, no, value);
    let has = |bits, yes, no| (libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K, yes, no, bits);
    let first_argument = || load(offset_of!(libc::seccomp_data, args));

    let mut all = vec![load(offset_of!(libc::seccomp_data, arch)), is(OWN, 1, 0), end(refused), load(offset_of!(libc::seccomp_data, nr))];
    #[cfg(target_arch = "x86_64")]
    all.extend([has(X32, 0, 1), end(refused)]);
    all.extend(NEVER.iter().flat_map(|call| [is(*call as u32, 0, 1), end(refused)]));
    // The flags of `clone3` lie in memory, where a filter cannot look. C libraries take `clone` if the kernel does not have it.
    all.extend([is(libc::SYS_clone3 as u32, 0, 1), end(error(libc::ENOSYS))]);
    all.extend([is(libc::SYS_clone as u32, 0, 4), first_argument(), has(NAMESPACES as u32, 0, 1), end(refused), end(ALLOWED)]);
    all.extend([is(libc::SYS_socket as u32, 0, 3 + SOCKETS.len() as u8), first_argument()]);
    all.extend((0..).zip(SOCKETS).map(|(before, family)| is(family as u32, SOCKETS.len() as u8 - before, 0)));
    all.extend([end(error(libc::EAFNOSUPPORT)), end(ALLOWED)]);
    all.extend([
        is(libc::SYS_socketpair as u32, 0, 4),
        first_argument(),
        is(libc::AF_UNIX as u32, 1, 0),
        end(error(libc::EAFNOSUPPORT)),
        end(ALLOWED),
    ]);
    all.extend([is(libc::SYS_prctl as u32, 0, 3), first_argument(), is(QUESTION as u32, 0, 1), end(error(ANSWER + VERSION))]);
    all.push(end(ALLOWED));
    all.into_iter().map(|(code, jt, jf, k)| libc::sock_filter { code: code as u16, jt, jf, k }).collect()
}

/// Takes these calls from this thread for good, and from all threads and programs that it starts. Without the permission for that, or on a
/// kernel that cannot do it, everything stays as it was.
///
/// The next version of the server is such a program: after `jetgate restart` it has the filter of this one, which nobody can take away, and
/// one more each time would make every call slower. So it asks first whether there is one that is at least as new.
pub fn refuse() {
    // SAFETY: the call takes numbers only. The kernel does not know this option and does nothing.
    let answer = unsafe { libc::prctl(QUESTION, 0, 0, 0, 0) };
    if answer < 0 && io::Error::last_os_error().raw_os_error() >= Some(ANSWER + VERSION) {
        return;
    }
    let mut rules = rules();
    let program = libc::sock_fprog { len: rules.len() as u16, filter: rules.as_mut_ptr() };
    // Before Linux 5.16, a filter also made the processor slower for its threads, against a program that runs code of strangers. The flag
    // leaves that as it was. Linux before 4.17 does not know it.
    for flags in [libc::SECCOMP_FILTER_FLAG_SPEC_ALLOW, 0] {
        // SAFETY: the kernel copies the program during the call, and it is as long as it says.
        if unsafe { libc::syscall(libc::SYS_seccomp, libc::SECCOMP_SET_MODE_FILTER, flags, &raw const program) } == 0 {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{env, fs, io, process::Command, ptr, thread};

    const INSIDE: &str = "JETGATE_TEST_OF_CALLS";

    #[test]
    fn the_server_goes_on_without_calls_that_it_never_needs() {
        // SAFETY: this call only reads.
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        if let Ok(who) = env::var(INSIDE) {
            return inside(who == "root");
        }
        // A filter stays, and other tests need what it refuses. So this test starts itself as a program of its own.
        for who in ["root", "somebody else"] {
            let mut command = Command::new(env::current_exe().unwrap());
            command.args(["--exact", "calls::tests::the_server_goes_on_without_calls_that_it_never_needs", "--nocapture"]).env(INSIDE, who);
            let output = command.output().unwrap();
            let said = String::from_utf8_lossy(&output.stdout) + String::from_utf8_lossy(&output.stderr);
            assert!(output.status.success() && said.contains("1 passed"), "{who}: {said}");
        }
    }

    fn inside(is_root: bool) {
        let filters = || {
            let status = fs::read_to_string("/proc/thread-self/status").unwrap();
            status.lines().find_map(|line| line.strip_prefix("Seccomp_filters:")).map(|count| count.trim().parse::<u32>().unwrap())
        };
        let before = filters();
        if !is_root {
            // SAFETY: the call takes numbers only.
            assert_eq!(unsafe { libc::setresuid(65534, 65534, 65534) }, 0);
            let advice = || crate::doors::advice(&io::ErrorKind::PermissionDenied.into(), 80);
            if !crate::rights::gets_no_new() {
                crate::rights::give_up_the_rest();
                assert_eq!(filters(), before, "the service has not said that it needs no new rights");
                assert!(advice().contains("setcap"));
            }
            // SAFETY: as above.
            assert_eq!(unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) }, 0);
            assert!(advice().contains("AmbientCapabilities"));
        }
        crate::rights::give_up_the_rest();
        crate::rights::give_up_the_rest();
        assert_eq!(filters(), before.map(|count| count + 1), "one filter, however often");

        let error = |result: libc::c_long| if result == -1 { io::Error::last_os_error().raw_os_error().unwrap() } else { 0 };
        // Without the filter, the kernel would find a mistake in each of these, so none of them does anything.
        let none = ptr::null::<u8>();
        // SAFETY: no call gets an address that the kernel could write to.
        let clone = |flags: i32| error(unsafe { libc::syscall(libc::SYS_clone, flags | libc::CLONE_SIGHAND, none, none, none, none) });
        // SAFETY: as above.
        let found = unsafe {
            [
                ("unshare", error(libc::syscall(libc::SYS_unshare, libc::CLONE_NEWUSER))),
                ("bpf", error(libc::syscall(libc::SYS_bpf, 9999, none, 0))),
                ("open_by_handle_at", error(libc::syscall(libc::SYS_open_by_handle_at, -1, none, 0))),
                #[cfg(target_arch = "x86_64")]
                ("getpid of x32", error(libc::syscall(libc::c_long::from(super::X32) | libc::SYS_getpid))),
                ("clone with a user namespace", clone(libc::CLONE_NEWUSER)),
                ("clone with a network", clone(libc::CLONE_NEWNET)),
                ("clone with mounts", clone(libc::CLONE_NEWNS)),
                ("ptrace", error(libc::syscall(libc::SYS_ptrace, libc::PTRACE_ATTACH, 0, none, none))),
            ]
        };
        assert_eq!(found, found.map(|(name, _)| (name, libc::EPERM)));
        // SAFETY: as above.
        assert_eq!(error(unsafe { libc::syscall(libc::SYS_clone3, none, 0) }), libc::ENOSYS);
        assert_eq!(clone(0), libc::EINVAL, "the kernel itself has looked at it");
        // SAFETY: the calls take numbers only.
        let socket = |family| error(unsafe { libc::socket(family, libc::SOCK_RAW, -1) }.into());
        // SAFETY: the kernel gets no address that it could write to.
        let pair = |family| error(unsafe { libc::socketpair(family, libc::SOCK_STREAM, 0, ptr::null_mut()) }.into());
        assert_eq!(pair(libc::AF_UNIX), libc::EFAULT);
        for family in super::SOCKETS {
            assert_ne!(socket(family), libc::EAFNOSUPPORT, "{family}");
        }
        for family in [libc::AF_ALG, libc::AF_VSOCK, libc::AF_PACKET, libc::AF_RDS, 0, 255] {
            assert_eq!((socket(family), pair(family)), (libc::EAFNOSUPPORT, libc::EAFNOSUPPORT), "{family}");
        }

        let start = || Command::new("true").status().unwrap().success();
        assert!(start() && thread::spawn(start).join().unwrap());
        assert!(!fs::read("/proc/self/status").unwrap().is_empty());
    }
}
