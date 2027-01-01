//! The names of commands, and which of them are words of a sentence too.
use std::{collections::HashMap, sync::LazyLock};

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Use {
    /// Nobody writes this word for anything else.
    Always,
    /// It does something without an argument. With one it may be part of a sentence.
    Alone,
    /// It needs arguments, and those of a command look like some.
    Word,
    /// The same, but a number is enough.
    Number,
}

type Names = HashMap<&'static [u8], Use>;

/// Programs, and the words that a shell knows itself.
static UNIX: LazyLock<Names> = LazyLock::new(|| {
    table(&[
        (
            Use::Always,
            "7z 7za aa-exec aa-status adduser agetty alias ansible ansible-config ansible-playbook apache2ctl apachectl apk apt-cache apt-get aptitude ar aria2c arp ash atq atrm awk axel az base32 base64 \
             basename basenc bash bashbug batcat blkid bpftrace brctl bsdtar bunzip2 busybox bzcat bzip2 cargo certbot chattr chgrp chmod chown chpasswd chroot chsh cksum clang \
             cmake cobc composer conda cp cpan cpio crictl crontab csh ctr curl dash dd deluser deno dirname dmidecode dmsetup dnf doas dos2unix dosbox \
             dpkg dpkg-reconfigure dvips easy_install easyrsa echo egrep elinks emacs env eval exec exiftool fdisk fgrep fusermount fuser g++ gawk gcc gcloud gcore \
             gdb gem getcap getent getfacl ghc ghostscript gimp grep groupadd gunzip gzip hexdump hping3 hub iconv ifdown ifup initctl insmod ionice ip6tables \
             ipcalc iptables irb iwconfig java javac jjs journalctl jq jrunscript jshell ksh ksshell kubectl launchctl ldapsearch ldconfig lftp lldb ln \
             loginctl losetup lsattr lscpu lshw lsmod lsof lspci lsusb ltrace lua luajit lynx mawk md5sum mkdir mkfifo mkfs mknod mktemp mmap modprobe \
             locate logname lsb_release lwp-download lwp-request killall mongo mongodump mongosh mosquitto msfvenom mtr mutt mv mysql mysqladmin mysqldump nano nasm nawk nc ncat ncftp netcat nft nginx nmap nmcli \
             nohup npm npx nsenter nslookup ntpdate octave od openssl openvpn parted passwd perl perl5 printenv pg_dump pg_dumpall pgrep php php-cgi php-fpm php5 php7 \
             php8 pico pidof pip pip3 pkexec pkill pmap pnpm podman printf psftp psql pstree ptx puppet python python2 python3 qemu rake rbash \
             perf pidstat pexec pwsh rlwrap run-parts readelf readlink realpath redis-cli restic rmdir rm rmmod rpm rsync rtorrent rustc rvim scp screen scutil sed setfacl setsid sftp sh sha1sum \
             sha256sum sha512sum shred smbclient smbmap socat sqlite3 sqlmap ssh ssh-keygen ssh-keyscan sshpass ssh-agent sshfs start-stop-daemon stdbuf strace \
             su sudo swapon sysctl systemctl systemd-run tac taskset tclsh tcpdump tcsh telnet terraform tftp tmux toybox traceroute truncate tshark \
             timedatectl torify torsocks twistd unsquashfs update-alternatives uudecode uuencode unalias unshare unxz unzip useradd userdel usermod valgrind vi vigr vim vimdiff vipw virsh visudo wget wget2 whoami whois \
             x-terminal-emulator xargs xterm xxd xz xzcat yarn yum zcat zgrep zip zsh zypper \
             bwrap capsh choom chrt cpulimit dbus-run-session dbus-send dtach eatmydata fakeroot faketime firejail linux32 linux64 logsave mapfile prlimit proxychains \
             proxychains4 readarray runcon runuser setarch setpriv systemd-cat systemd-inhibit unbuffer xvfb-run",
        ),
        (
            Use::Alone,
            "df dir dmesg du export free groups halt history hostname htop id ifconfig ip iostat jobs last lastlog ls lsblk mount netstat nproc \
             poweroff ps pwd reboot route sar shutdown ss umount uname unset uptime users vdir vmstat w who",
        ),
        (
            Use::Word,
            ". apt at aws batch bind brew builtin bun cat cc chpass column comm command compress convert cut date diff dig docker ed ex expand expect fetch file \
             find fish flock fold gh git go head helm host install join kotlin less link links logger look lp mail make man more nice nl node open \
             pacman paste patch pr print rev ruby scala script select service set sg snap sort source split stat strings svn tail tar tee top trap tree tr type uniq \
             unlink watch wall whereis which wish write yes",
        ),
        (Use::Number, "factor init kill ping ping6 seq sleep usleep timeout tty"),
    ])
});

/// These only say how they are to be used when nothing stands behind them.
pub fn needs_more(name: &[u8]) -> bool {
    [
        &b"rm"[..],
        b"mv",
        b"cp",
        b"ln",
        b"ip",
        b"unset",
        b"mkdir",
        b"rmdir",
        b"chmod",
        b"chown",
        b"chgrp",
        b"basename",
        b"dirname",
        b"grep",
        b"sed",
        b"awk",
        b"eventcreate",
    ]
    .contains(&name)
}

/// Commands that do nothing without another word, or tell only what is no secret. Most of them are names of fields and words of everybody's too.
/// None of these: what starts a shell, lists files, folders, programs, visitors or connections, and the words that hold a program together.
pub fn is_small(name: &[u8]) -> bool {
    const OTHER: [&[u8]; 11] = [b"sh", b"su", b"ls", b"ps", b"du", b"ss", b"w", b"if", b"fi", b"do", b"in"];
    name.len() < 3 && !name.is_empty() && name.iter().all(u8::is_ascii_alphabetic) && !OTHER.contains(&name)
        || [&b"free"[..], b"groups", b"jobs", b"uptime", b"ver"].contains(&name)
}

/// Whether a command whose name is a word gets an order that is none of a sentence: `docker ps`
pub fn is_order(name: &[u8], word: &[u8]) -> bool {
    let known: &[&str] = match name {
        b"aws" => &["s3", "ec2", "iam", "sts", "ssm", "lambda", "configure", "secretsmanager"],
        b"docker" => &["ps", "run", "exec", "images", "inspect", "pull", "build", "cp", "logs", "rm", "rmi", "info", "version"],
        b"git" => &["clone", "config", "init", "log", "status", "checkout", "fetch", "pull", "push"],
        b"composer" => &["require", "global", "create-project", "exec", "install", "run-script", "update"],
        b"gem" => &["install", "exec", "fetch", "push", "server"],
        b"go" => &["run", "install", "generate", "tool"],
        b"ip" => &["a", "addr", "address", "r", "route", "link", "neigh"],
        b"pip" => &[
            "install",
            "uninstall",
            "download",
            "freeze",
            "inspect",
            "list",
            "show",
            "check",
            "config",
            "search",
            "cache",
            "index",
            "wheel",
            "hash",
            "lock",
            "debug",
            "help",
        ],
        b"ps" => &["aux", "auxf", "auxww", "ax", "axu", "ef"],
        b"puppet" => &["apply", "agent", "module", "resource"],
        b"route" => &["add", "change", "del", "delete", "flush", "get", "print"],
        b"snap" | b"brew" | b"apt" | b"helm" => &["install", "list", "remove", "update"],
        b"tar" => &["cf", "cvf", "cfz", "czf", "czvf", "cjf", "xf", "xvf", "xzf", "xzvf", "xfz", "zxf", "zxvf", "zcf", "zcvf", "tf", "tvf"],
        _ => &[],
    };
    known.iter().any(|known| word == known.as_bytes())
}

/// Commands that nobody writes in an English sentence, but in one of another language: "su casa", "-ar, -er, -ir", "od rana".
pub fn is_foreign(name: &[u8]) -> bool {
    [
        &b"su"[..],
        b"ar",
        b"sed",
        b"od",
        b"ash",
        b"dash",
        b"hub",
        b"alias",
        b"screen",
        b"gem",
        b"zip",
        b"octave",
        b"composer",
        b"puppet",
        b"parted",
        b"truncate",
        b"java",
        b"axel",
        b"perf",
        b"mv",
        b"tac",
        b"dd",
        b"env",
        b"echo",
        b"locate",
    ]
    .contains(&name)
}

/// Small commands, and words of everybody's that tell who is there and which way a message takes. People write each of them on a line of its own,
/// and so do pages for the names of their pictures: groups, history, route.
pub fn is_line(name: &[u8]) -> bool {
    is_small(name) || is_everyday(name) && !acts(name) || name == b"w"
}

/// Whether the command stops the machine or starts a shell, without another word.
pub fn acts(name: &[u8]) -> bool {
    [&b"reboot"[..], b"halt", b"poweroff", b"shutdown", b"init", b"sh", b"bash", b"zsh", b"dash", b"ksh", b"csh", b"ash", b"busybox"]
        .contains(&name)
}

/// These are words of everybody's: "Fast & free"
pub fn is_everyday(name: &[u8]) -> bool {
    [&b"free"[..], b"groups", b"halt", b"history", b"jobs", b"last", b"mount", b"route", b"shutdown", b"users", b"who"].contains(&name)
}

/// Programs of Windows, the words of its command line, and the short names in PowerShell.
static WINDOWS: LazyLock<Names> = LazyLock::new(|| {
    table(&[
        (
            Use::Always,
            "appcmd attrib auditpol bcdedit bitsadmin bootcfg cacls certreq certutil chkdsk chkntfs cipher cmd cmdkey cmstp convertto-securestring copy-item cscript csvde \
             curl diskpart diskshadow driverquery dsadd dsget dsquery eventcreate findstr forfiles fsutil ftp gcim gpresult gpupdate gwmi icacls icm iex ipconfig irm \
             iwmi iwr ldifde logman makecab mklink msbuild mshta msiexec mstsc nbtstat netdom netsh netstat nltest nslookup ntdsutil openfiles pathping pcalua \
             powershell psexec pwsh qprocess quser qwinsta regedit regini regsvcs regsvr32 robocopy rundll32 runas rwinsta saps schtasks secedit setspn setx sfc spps syskey \
             systeminfo takeown taskkill tasklist telnet tftp tracerpt tracert tskill tzutil vssadmin wbadmin wevtutil wget whoami winrm winrs wmic wscript wusa xcopy",
        ),
        (Use::Alone, "arp assoc dir ftype getmac hostname net set tree ver vol gci gps gsv ls path ps route"),
        (
            Use::Word,
            "ac at break call cat cd chdir choice clc clp comp compact cp copy cpi cpp date del diff driver echo erase exit expand fc fhx find fl for format ft fw gal gc gcm gi gl gm \
             goto gp group gu gv help if ii ipal ipcsv ipmo kill label logoff man md measure mi mkdir mode more mount move mp msg mv nal ndr ni nv open ogv pause popd print prompt pushd pwd \
             query r rd rdr recover reg rem ren rename replace rjb rm rmdir rmo rni rnp rp rsn rv rvpa sajb sal sasv sbp sc select shutdown si sl sleep sort sp start subst sv tee time title trcm \
             type verify where write",
        ),
        (Use::Number, "ping timeout waitfor"),
    ])
});

/// All names of `of_windows` that do not end like a file.
pub fn all_of_windows() -> impl Iterator<Item = &'static [u8]> {
    WINDOWS.keys().copied()
}

/// How one uses the command `name` of Windows, in any case and also as `name.exe`.
pub fn of_windows(name: &[u8]) -> Option<Use> {
    let name = name.to_ascii_lowercase();
    let end = [&b".exe"[..], b".com", b".bat", b".cmd", b".ps1", b".vbs", b".msc"]
        .into_iter()
        .find(|end| name.len() > end.len() && name.ends_with(end));
    match end {
        Some(_) => Some(Use::Always),
        None => WINDOWS.get(&name[..]).copied(),
    }
}

fn table(lists: &[(Use, &'static str)]) -> Names {
    lists.iter().flat_map(|(kind, names)| names.split_whitespace().map(|name| (name.as_bytes(), *kind))).collect()
}

/// How one uses the command `name` of a Unix system. Nothing: there is no such command.
pub fn of_unix(name: &[u8]) -> Option<Use> {
    // python3.12, php8.3
    let versioned = || {
        let end = name.iter().rposition(|c| !c.is_ascii_digit() && *c != b'.')? + 1;
        UNIX.get(&name[..end]).filter(|kind| **kind == Use::Always && end < name.len())
    };
    UNIX.get(name).or_else(versioned).copied()
}
