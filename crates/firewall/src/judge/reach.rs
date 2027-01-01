//! Reads the addresses in a text, and says whether one leads where no visitor has business: to the machine that would ask for it, into the
//! network behind it, to the keys that a cloud hands to its machines, or into a program that takes it for an order.
//!
//! An address of this machine is no attack by itself: whoever signs in with a program on their own computer sends `http://localhost:51004/callback`.
//! It is one when it is written so that nobody recognises it, or when it leads to a service that never speaks to visitors.
use super::effort;
use memchr::{memchr, memchr_iter};
use std::net::{Ipv4Addr, Ipv6Addr};

/// The name of a server is not longer.
const LONGEST: usize = 253;

/// Ways into a program, and to services that take whatever is sent for their own language. Nobody has a page there.
const WAYS: [&str; 21] = [
    "php",
    "expect",
    "phar",
    "zip",
    "glob",
    "data",
    "compress.zlib",
    "compress.bzip2",
    "ogg",
    "rar",
    "ssh2.exec",
    "ssh2.shell",
    "ssh2.sftp",
    "ssh2.scp",
    "gopher",
    "dict",
    "netdoc",
    "rmi",
    "iiop",
    "tftp",
    "local_file",
];

/// What a program asks another machine with.
const ASKING: [&str; 26] = [
    "http",
    "https",
    "ftp",
    "ftps",
    "sftp",
    "ssh",
    "scp",
    "telnet",
    "ldap",
    "ldaps",
    "smb",
    "nfs",
    "redis",
    "rediss",
    "mongodb",
    "mysql",
    "postgres",
    "postgresql",
    "amqp",
    "smtp",
    "imap",
    "pop3",
    "git",
    "svn",
    "feed",
    "view-source",
];

/// Names under which clouds, containers and testers answer, with everything in front of them.
const HIDDEN: [&str; 23] = [
    "metadata.packet.net",
    "metadata.platformequinix.com",
    "metadata.google.internal",
    "metadata.goog",
    "metadata.tencentyun.com",
    "metadata.oraclecloud.com",
    "instance-data",
    "instance-data.ec2.internal",
    "rancher-metadata",
    "service.consul",
    "kubernetes.default",
    "kubernetes.default.svc",
    "kubernetes.default.svc.cluster.local",
    "nip.io",
    "sslip.io",
    "xip.io",
    "localtest.me",
    "lvh.me",
    "vcap.me",
    "1u.ms",
    "rbndr.us",
    "rebind.it",
    "rebind.network",
];

/// Servers that tell a tester who has asked them.
const TESTERS: [&str; 18] = [
    "burpcollaborator.net",
    "oastify.com",
    "oast.fun",
    "oast.me",
    "oast.pro",
    "oast.live",
    "oast.site",
    "oast.online",
    "interact.sh",
    "interactsh.com",
    "dnslog.cn",
    "ceye.io",
    "requestbin.net",
    "bxss.me",
    "xss.ht",
    "eyes.sh",
    "dnslog.link",
    "pingb.in",
];

/// Machines of the network that a program sees, by the names that people give them.
const INSIDE: [&str; 7] =
    ["localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback", "loopback", "host.docker.internal", "gateway.docker.internal"];

/// Services that never speak to a visitor, or only to one who administers them.
const SERVICES: [u16; 58] = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 465, 587, 636, 873, 993, 995, 1433, 1521, 2049, 2181, 2375, 2376, 2379,
    3306, 3389, 4040, 4444, 5432, 5601, 5672, 5900, 5984, 6379, 6443, 7001, 7077, 8009, 8020, 8086, 8500, 9001, 9042, 9092, 9200, 9300,
    10250, 10255, 11211, 15672, 27017, 28017, 50070, 50075, 61616,
];

/// What such services have to say, and pages that only an administrator opens.
const PATHS: [&str; 34] = [
    "admin",
    "administrator",
    "server-status",
    "server-info",
    "nginx_status",
    "_cat",
    "_search",
    "_cluster",
    "_nodes",
    "_all_dbs",
    "containers",
    "images/json",
    "actuator",
    "manager",
    "console",
    "phpmyadmin",
    "solr",
    "jenkins",
    "jolokia",
    "jmx-console",
    "web-console",
    "etc/",
    ".env",
    ".git",
    "api/v1/namespaces",
    "api/v1/pods",
    "v2/keys",
    "flag",
    "secret",
    "private",
    "internal",
    "debug",
    "metrics",
    "info/version",
];

/// Where clouds hand out keys, whatever the name of the server in front of it.
const KEYS: [&str; 9] = [
    "latest/meta-data",
    "latest/user-data",
    "latest/dynamic",
    "latest/api/token",
    "computemetadata/",
    "metadata/instance",
    "metadata/identity",
    "metadata/v1",
    "opc/v",
];

/// Folders in which a system keeps what is its own.
const FOLDERS: [&str; 24] = [
    "etc",
    "proc",
    "root",
    "usr",
    "opt",
    "srv",
    "tmp",
    "dev",
    "sys",
    "run",
    "boot",
    "bin",
    "sbin",
    "windows",
    "winnt",
    "inetpub",
    "var/www",
    "var/log",
    "var/lib",
    "var/run",
    "var/spool",
    "var/backups",
    "var/tmp",
    "app",
];

/// To whom an address leads.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Host {
    Outside,
    /// This machine or its network, as people write it.
    Inside,
    /// The same, written so that nobody sees it, or one that only an attacker asks.
    Hidden,
}

/// Whether an address in the text leads inside.
pub fn leads_inside(s: &[u8]) -> bool {
    leads_somewhere(s, true)
}

/// The same without programs of others, as in `http://example.com/a.txt?`: what one of them is depends on who asks for it.
pub fn surely_leads_inside(s: &[u8]) -> bool {
    leads_somewhere(s, false)
}

fn leads_somewhere(s: &[u8], with_programs: bool) -> bool {
    // In a list of addresses each one has the others behind it, so what is asked about the rest of the text is found once.
    let begin = s.len() - s.trim_ascii_start().len();
    let last_blank = s.trim_ascii_end().iter().rposition(|c| *c == b' ');
    let mut files = Files { s: s.trim_ascii_end(), length: s.len(), end: None, point: None };
    is_bare(s)
        || is_masked(s)
        || is_share(s)
        || asks_tester(s)
        || effort::tries(memchr_iter(b':', s)).any(|at| {
            let scheme =
                &s[at - s[..at].iter().rev().take(16).take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_')).count()..at];
            // ssh2.exec, but not "text.http"
            let scheme =
                if scheme.contains(&b'.') && !is_way(scheme) { scheme.rsplit(|c| *c == b'.').next().unwrap_or(scheme) } else { scheme };
            let rest = &s[at + 1..];
            let slashes = rest.iter().take(4).take_while(|c| matches!(c, b'/' | b'\\')).count();
            let address = &rest[slashes..];
            if scheme.eq_ignore_ascii_case(b"data") && slashes == 0 {
                return holds_program(rest);
            }
            if scheme.eq_ignore_ascii_case(b"jar") {
                // jar:http://example.com/a.zip!/b
                let end = rest.iter().position(|c| matches!(c, 0..=b' ' | b'"' | b'\'')).unwrap_or(rest.len());
                effort::spend(end);
                return rest[..end].windows(2).any(|two| two == b"!/");
            }
            if scheme.eq_ignore_ascii_case(b"file") {
                // The whole value is the first folder of a system or of a drive: file:///, file:///c:/
                let is_root = || {
                    let drive = address.strip_suffix(b"/").or_else(|| address.strip_suffix(b"\\")).unwrap_or(address);
                    address.is_empty() || matches!(drive, [letter, b':'] if letter.is_ascii_alphabetic())
                };
                return slashes > 0 && leads_to_system(address) || slashes > 2 && at - scheme.len() == begin && is_root();
            }
            if slashes < 2 {
                // http:127.0.0.1 and http:/127.0.0.1 are read as addresses too.
                let is_loose = || {
                    let server = authority(address).server;
                    server.first().is_some_and(|c| c.is_ascii_digit() || *c == b'[')
                        && (host(server) != Host::Outside || is_disguised(server))
                };
                return ["http", "https", "ftp"].iter().any(|word| scheme.eq_ignore_ascii_case(word.as_bytes())) && is_loose()
                    || scheme.eq_ignore_ascii_case(b"netdoc") && slashes == 1;
            }
            // The program that opens the text finds another one there: the whole text is the address.
            let from = at - scheme.len();
            let is_whole = || (from <= begin || s[from - 1] == b'=') && last_blank.is_none_or(|blank| blank < at);
            if with_programs
                && ["http", "https", "ftp", "ftps"].iter().any(|word| scheme.eq_ignore_ascii_case(word.as_bytes()))
                && is_whole()
                && brings_program(address, &mut files)
            {
                return true;
            }
            let is_page = || ["http", "https", "ftp"].iter().any(|word| scheme.eq_ignore_ascii_case(word.as_bytes()));
            if is_page() && is_whole() && is_written_oddly(address) {
                return true;
            }
            // Another page may look which services answer on the computer of the visitor, and browsers report it.
            let is_socket = scheme.eq_ignore_ascii_case(b"ws") || scheme.eq_ignore_ascii_case(b"wss");
            is_way(scheme)
                || is_socket && host(authority(address).server) == Host::Hidden
                || !is_socket && ASKING.iter().any(|known| scheme.eq_ignore_ascii_case(known.as_bytes())) && is_inside(address)
        })
}

fn begins(s: &[u8], word: &str) -> bool {
    s.len() >= word.len() && s[..word.len()].eq_ignore_ascii_case(word.as_bytes())
}

fn is_way(scheme: &[u8]) -> bool {
    WAYS.iter().any(|way| scheme.eq_ignore_ascii_case(way.as_bytes()))
}

/// Whether the whole value is an address that is written so that people or a check take it for another one: `https://www.example.com@evil.example/`,
/// `/\/evil.example`, `/%09/evil.example`, `//evil.example/%2f..`
fn is_masked(s: &[u8]) -> bool {
    /// What the name of a site ends with, and hardly the name of a person who signs in.
    const ENDINGS: [&str; 6] = [".com", ".net", ".org", ".edu", ".gov", ".info"];
    let s = s.trim_ascii();
    let is_page = ["http:", "https:"].iter().find(|scheme| begins(s, scheme));
    if s.len() > 2048 || is_page.is_none() && !matches!(s.first(), Some(b'/' | b'\\' | b'%')) || memchr(b' ', s).is_some() {
        return false;
    }
    let s = &s[is_page.map_or(0, |scheme| scheme.len())..];
    // The signs in front of the name.
    let (mut at, mut slashes, mut backslashes, mut is_coded) = (0, 0, 0, false);
    while let [first, rest @ ..] = &s[at..] {
        let code = if *first == b'%' { rest.get(..2) } else { None };
        match (first, code) {
            (b'/', _) => slashes += 1,
            (b'\\', _) => backslashes += 1,
            (b'\t' | b'\r' | b'\n', _) => is_coded = true,
            // https:%2F%2Fwww.example.com is a value that some browsers write like this.
            (_, Some([b'2', b'f' | b'F'])) => (slashes, is_coded) = (slashes + 1, is_coded || is_page.is_none()),
            (_, Some([b'5', b'c' | b'C'])) => (backslashes, is_coded) = (backslashes + 1, true),
            (_, Some([b'0', b'0' | b'9' | b'a' | b'A' | b'd' | b'D'])) => is_coded = true,
            _ => break,
        }
        at += if code.is_some() { 3 } else { 1 };
    }
    let Address { server, name, path, .. } = authority(&s[at..]);
    let is_server = || {
        let end = server.iter().rposition(|c| *c == b'.').map_or(0, |n| n + 1);
        end > 1
            && server.len() > end + 1
            && server[end..].iter().all(u8::is_ascii_alphabetic)
            && server.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-'))
    };
    // \/favicon.ico is /favicon.ico for a script.
    let is_mixed = slashes > 0 && backslashes > 0 && &s[..at] != b"\\/";
    let hides_slashes = slashes + backslashes > 1 && (is_coded || is_mixed || slashes > 2);
    if hides_slashes && (is_server() || name.is_some() && !server.is_empty()) {
        return true;
    }
    let is_short = is_page.is_none() && s.starts_with(b"//") && at == 2;
    if !(is_short || is_page.is_some() && at == 2) {
        return false;
    }
    // Who signs in has a name, and not that of a site.
    let is_site = |name: &[u8]| {
        memchr(b':', name).is_none()
            && name.iter().all(|c| c.is_ascii_alphanumeric() || b"-._@".contains(c))
            && (begins(name, "www.")
                || memchr(b'@', name).is_some()
                || ENDINGS.iter().any(|end| name.len() > end.len() && begins(&name[name.len() - end.len()..], end)))
    };
    // http://evil.example\@www.example.com
    let has_other = || path.strip_prefix(b"\\").is_some_and(|rest| rest.starts_with(b"@") || begins(rest, "www."));
    let climbs = || {
        let rest = &path[1..];
        let rest = if begins(rest, "%2f") { &rest[3..] } else { rest };
        [&b".."[..], b"%2e%2e", b"%2E%2E"].iter().any(|dots| rest.strip_prefix(*dots).is_some_and(|rest| matches!(rest, [] | [b'/', ..])))
    };
    name.is_some_and(is_site) || has_other() || path.starts_with(b"/") && is_server() && climbs()
}

/// Whether an address leads to a program on a machine without a name, or has a question mark at its end, which takes what somebody else writes behind it:
/// `http://203.0.113.9/shell.txt`, `http://example.com/shell.txt?`
fn brings_program(address: &[u8], files: &mut Files) -> bool {
    /// Endings of programs, and of texts that a server hands out as they are.
    const ENDINGS: [&str; 16] =
        ["txt", "sh", "pl", "py", "phtml", "inc", "phar", "bat", "ps1", "exe", "elf", "dll", "hta", "vbs", "war", "jsp"];
    let Address { server, path, .. } = authority(address);
    let Some((ending, is_cut)) = files.ending(path) else { return false };
    let is_among = |names: &[&str]| names.iter().any(|name| ending.eq_ignore_ascii_case(name.as_bytes()));
    let is_number = number(server).is_some();
    is_among(&ENDINGS) && (is_number || is_cut) || is_number && is_cut && is_among(&["php", "asp", "aspx"])
}

/// The names of files to which the addresses in a text lead, one address after the other.
struct Files<'a> {
    /// Without the blanks behind it.
    s: &'a [u8],
    /// With them.
    length: usize,
    /// Where the first `?` or `#` behind the last address stands, or the end of the text.
    end: Option<usize>,
    /// The last point before it.
    point: Option<usize>,
}

impl<'a> Files<'a> {
    /// The ending of the file to which a path leads, and whether nothing but a question mark is behind it. `path` goes to the end of the text.
    fn ending(&mut self, path: &[u8]) -> Option<(&'a [u8], bool)> {
        let from = (self.length - path.len()).min(self.s.len());
        let end = match self.end.filter(|end| *end >= from) {
            Some(end) => end,
            None => {
                let end = self.s[from..].iter().position(|c| matches!(c, b'?' | b'#')).map_or(self.s.len(), |n| from + n);
                self.point = self.s[from..end].iter().rposition(|c| *c == b'.').map(|n| from + n);
                self.end = Some(end);
                end
            }
        };
        let point = self.point.filter(|point| *point >= from)?;
        Some((&self.s[point + 1..end], self.s.len() == end + 1 && self.s[end] == b'?'))
    }
}

/// Whether the whole value is an address that nobody reads as what it is: `http://0xd8.0x3a.0xd6.0xce/`. Or a way out of the folder that does not even
/// begin in one: `http://example.com/../a`. Whether a plain `http://192.168.1.1/` belongs in a request depends on the site, so a rule decides that.
fn is_written_oddly(address: &[u8]) -> bool {
    let Address { server, path, .. } = authority(address);
    server.first().is_some_and(|c| c.is_ascii_digit() || *c == b'[') && is_disguised(server)
        || !server.is_empty() && (path.starts_with(b"/../") || path.starts_with(b"\\..\\"))
}

/// Whether the number of a server is written as no person and no program writes it: `0330.072.0326.0316`, `0xd83ad6ce`, `3627734734`,
/// `[::ffff:216.58.214.206]`, `472.314.470.462`
fn is_disguised(server: &[u8]) -> bool {
    if let Some(six) = server.strip_prefix(b"[") {
        let six = six.strip_suffix(b"]").unwrap_or(six);
        return (six.starts_with(b"::ffff:") || six.starts_with(b"::")) && six.iter().filter(|c| **c == b'.').count() == 3;
    }
    // 472.314.470.462: a system that keeps the last eight bits of each number goes to 216.58.214.206.
    let is_too_large = |part: &[u8]| part.len() < 6 && std::str::from_utf8(part).is_ok_and(|part| part.parse().is_ok_and(|n: u32| n > 255));
    number(server).is_some_and(|(_, is_plain)| !is_plain)
        || server.iter().filter(|c| **c == b'.').count() == 3 && server.split(|c| *c == b'.').all(is_too_large)
}

/// The folder that Windows shares with those who administer a machine: `\\server\c$\users`, also behind the slash of an address
fn is_share(s: &[u8]) -> bool {
    let s = s.trim_ascii_start();
    let Some(rest) = s.strip_prefix(b"/").unwrap_or(s).strip_prefix(b"\\\\") else { return false };
    let mut parts = rest.split(|c| matches!(c, b'\\' | b'/'));
    parts.next().is_some_and(|server| !server.is_empty() && server.len() <= LONGEST)
        && parts.next().and_then(|name| name.strip_suffix(b"$")).is_some_and(|name| {
            matches!(name, [letter] if letter.is_ascii_alphabetic())
                || ["admin", "ipc"].iter().any(|known| name.eq_ignore_ascii_case(known.as_bytes()))
        })
}

/// Whether the name of a tester's server stands anywhere, with the long number in front of it that says whose test it was.
fn asks_tester(s: &[u8]) -> bool {
    memchr_iter(b'.', s).any(|at| {
        let rest = &s[at + 1..];
        TESTERS.iter().any(|name| begins(rest, name) && !rest.get(name.len()).is_some_and(u8::is_ascii_alphanumeric)) && {
            let label = s[..at].iter().rev().take(40).take_while(|c| c.is_ascii_alphanumeric()).count();
            label > 15 && s[at - label..at].iter().any(u8::is_ascii_digit)
        }
    })
}

/// The text begins with a server and has no scheme: `//127.1/`, `169.254.169.254/latest/`, `localhost:6379`
fn is_bare(s: &[u8]) -> bool {
    let s = s.trim_ascii_start();
    if let Some(address) = s.strip_prefix(b"//") {
        return is_inside(address);
    }
    let is_start = s.first().is_some_and(|c| c.is_ascii_digit() || *c == b'[')
        || INSIDE.iter().chain(&HIDDEN).chain(&TESTERS).any(|name| begins(s, name));
    let address = authority(s);
    let is_plain = || {
        memchr(b'%', address.server).is_none()
            && (address.server.iter().filter(|c| **c == b'.').count() == 3 || !address.server.first().is_some_and(u8::is_ascii_digit))
    };
    // A number alone is a number, and 127.0.0.1 the address of some visitor.
    let is_visitor = || (s.starts_with(b"0.0.0.0") || s.starts_with(b"127.")) && address.port.is_none();
    is_start && is_plain() && !is_visitor() && leads(&address)
        // The name of a tester's server is enough: it is there to be looked up.
        || s.len() <= LONGEST && memchr::memchr(b'.', s).is_some() && s.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_')) && host(s) == Host::Hidden && !s[0].is_ascii_digit()
}

/// Whether what stands behind the slashes of an address leads inside.
fn is_inside(address: &[u8]) -> bool {
    leads(&authority(address))
}

fn leads(address: &Address) -> bool {
    let path = &address.path[address.path.iter().take_while(|c| matches!(c, b'/' | b'\\')).count()..];
    // http://unix:/var/run/docker.sock:/containers/json
    if address.server.eq_ignore_ascii_case(b"unix") && leads_to_system(path) {
        return true;
    }
    match host(address.server) {
        Host::Hidden => true,
        // A program that waits for an answer on somebody's own computer never has the port of the web.
        Host::Inside => {
            address.name.is_some()
                || address.has_odd_port
                || (address.server.starts_with(b"127.") || address.server == b"[::1]") && address.port.is_none()
                || address.port.is_some_and(|port| SERVICES.contains(&port))
                || PATHS.iter().chain(&KEYS).any(|known| begins(path, known))
        }
        Host::Outside => {
            // http://redis:6379: a name without a point is one of the own network.
            let is_neighbour = || {
                address.port.is_some_and(|port| SERVICES.contains(&port) && !matches!(port, 80 | 443))
                    && address.server.first().is_some_and(u8::is_ascii_alphabetic)
                    && address.server.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
            };
            !address.server.is_empty() && KEYS.iter().any(|known| begins(path, known)) || is_neighbour()
        }
    }
}

struct Address<'a> {
    server: &'a [u8],
    port: Option<u16>,
    /// Something that is no number stands where the port belongs: `localhost:+11211a`
    has_odd_port: bool,
    path: &'a [u8],
    /// What stands in front of the server: `name@server`
    name: Option<&'a [u8]>,
}

fn authority(s: &[u8]) -> Address<'_> {
    let end = s
        .iter()
        .position(|c| {
            matches!(
                c,
                0..=b' ' | b'/' | b'\\' | b'?' | b'#' | b'"' | b'\'' | b'<' | b'>' | b'`' | b'|' | b',' | b';' | b'(' | b')' | b'{' | b'}'
            )
        })
        .unwrap_or(s.len());
    effort::spend(end / 4);
    let (all, path) = s.split_at(end);
    let (name, all) = match all.iter().rposition(|c| *c == b'@') {
        Some(at) => (Some(&all[..at]), &all[at + 1..]),
        None => (None, all),
    };
    let length = if all.starts_with(b"[") {
        all.iter().position(|c| *c == b']').map_or(all.len(), |n| n + 1)
    } else {
        all.iter().position(|c| *c == b':').unwrap_or(all.len())
    };
    let port = all[length..].strip_prefix(b":").unwrap_or_default();
    let has_odd_port = matches!(port, [b'+' | b'0'..=b'9', ..]) && !port.iter().all(|c| c.is_ascii_digit() || *c == b':');
    let port = std::str::from_utf8(port).ok().and_then(|port| port.parse().ok());
    Address { server: &all[..length], port, has_odd_port, path, name }
}

/// Who answers under this name.
fn host(name: &[u8]) -> Host {
    let name = &name[..name.iter().rposition(|c| *c != b'.').map_or(0, |n| n + 1)];
    if name.is_empty() {
        return Host::Outside;
    }
    if name.len() > LONGEST {
        // No name is that long, but a number may have any count of zeros in front of it.
        return if name.iter().all(|c| c.is_ascii_hexdigit() || matches!(c, b'.' | b'x' | b'X')) { Host::Hidden } else { Host::Outside };
    }
    if let Some(name) = name.strip_prefix(b"[") {
        let name = name.strip_suffix(b"]").unwrap_or(name);
        let name = &name[..name.iter().position(|c| *c == b'%').unwrap_or(name.len())];
        let who = std::str::from_utf8(name).ok().and_then(|name| name.parse().ok()).map_or(Host::Outside, of_six);
        // Everybody writes ::1 for the own computer. 0:0:0:0:0:0:0:1 is there to get past a check.
        return if who == Host::Inside && name != b"::1" && name.ends_with(b":1") && name.iter().all(|c| b"0:1".contains(c)) {
            Host::Hidden
        } else {
            who
        };
    }
    // loc%61lhost, and evil.example%23.example.com, where only some programs see the end of the name
    let first = memchr(b'%', name).and_then(|at| {
        let code = std::str::from_utf8(name.get(at + 1..at + 3)?).ok()?;
        Some((u8::from_str_radix(code, 16).ok()?, name.get(at + 3) == Some(&b'.')))
    });
    if first.is_some_and(|(c, is_end)| c.is_ascii_alphanumeric() || c < b' ' || is_end && c != b'/') {
        return Host::Hidden;
    }
    // ①②⑦.⓪.⓪.① and 127。0。0。1 are read like the plain signs.
    if name.windows(2).any(|two| matches!(two, [0xe2, 0x91..=0x93]))
        || name.windows(3).any(|three| matches!(three, [0xe3, 0x80, 0x82] | [0xef, 0xbc, 0x8e | 0x90..=0x99]))
    {
        return Host::Hidden;
    }
    if name[0].is_ascii_digit() {
        return number(name).map_or_else(|| named(name), |(address, is_plain)| of_four(address, is_plain));
    }
    named(name)
}

fn named(name: &[u8]) -> Host {
    // a.b.nip.io belongs to nip.io.
    let is_of = |known: &str| {
        name.len() >= known.len()
            && name[name.len() - known.len()..].eq_ignore_ascii_case(known.as_bytes())
            && (name.len() == known.len() || name[name.len() - known.len() - 1] == b'.')
    };
    // The address stands in front of these: 127.0.0.1.nip.io. They are sites of their own as well.
    let is_alone = || {
        ["nip.io", "sslip.io", "xip.io", "1u.ms", "rbndr.us", "rebind.it", "rebind.network"]
            .iter()
            .any(|known| name.eq_ignore_ascii_case(known.as_bytes()))
    };
    if HIDDEN.iter().chain(&TESTERS).any(|known| is_of(known)) && !is_alone() {
        Host::Hidden
    } else if INSIDE.iter().any(|known| is_of(known)) || is_of("svc.cluster.local") {
        Host::Inside
    } else {
        Host::Outside
    }
}

fn of_six(address: Ipv6Addr) -> Host {
    let parts = address.segments();
    match parts {
        [0, 0, 0, 0, 0, 0, 0, 1] => Host::Inside,
        [0, 0, 0, 0, 0, 0 | 0xffff, high, low] | [0x64, 0xff9b, 0, 0, 0, 0, high, low] | [0x2002, high, low, ..] => {
            if of_four(Ipv4Addr::from(u32::from(high) << 16 | u32::from(low)), false) == Host::Outside {
                Host::Outside
            } else {
                Host::Hidden
            }
        }
        [0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254] | [0xfd20, 0xce, 0, 0, 0, 0, 0, 0x254] => Host::Hidden,
        [first, ..] if first & 0xfe00 == 0xfc00 || first & 0xffc0 == 0xfe80 => Host::Inside,
        _ => Host::Outside,
    }
}

/// `is_plain`: four numbers with points, as everybody writes them.
fn of_four(address: Ipv4Addr, is_plain: bool) -> Host {
    let is_of_cloud = matches!(
        address.octets(),
        [169, 254, 169, 254 | 253] | [169, 254, 170, 2 | 23] | [100, 100, 100, 200] | [192, 0, 0, 192] | [168, 63, 129, 16]
    );
    let is_inside = address.is_loopback()
        || address.is_private()
        || address.is_link_local()
        // 00.00.00.01 is the number of a version, and leads nowhere.
        || address.is_unspecified()
        || matches!(address.octets(), [100, 64..=127, ..]);
    if is_of_cloud || address.is_unspecified() || is_inside && !is_plain {
        Host::Hidden
    } else if is_inside {
        Host::Inside
    } else {
        Host::Outside
    }
}

/// Reads a number as systems do: 127.0.0.1, 127.1, 0x7f.1, 0177.0.0.1 and 2130706433 are the same. And whether it is written in the usual way.
fn number(name: &[u8]) -> Option<(Ipv4Addr, bool)> {
    let count = name.iter().filter(|c| **c == b'.').count() + 1;
    if count > 4 {
        return None;
    }
    let (mut value, mut is_plain) = (0u64, count == 4);
    for (n, part) in name.split(|c| *c == b'.').enumerate() {
        let (digits, base) = match part {
            [b'0', b'x' | b'X', digits @ ..] => (digits, 16),
            [b'0', b'o' | b'O', digits @ ..] => (digits, 8),
            [b'0', digits @ ..] if !digits.is_empty() => (digits, 8),
            _ => (part, 10),
        };
        is_plain &= base == 10;
        let part = u64::from_str_radix(std::str::from_utf8(digits).ok()?, base).ok()?;
        // The last number fills all places that are left.
        let places = if n + 1 == count { 5 - count } else { 1 };
        if digits.starts_with(b"+") || part >= 1 << (8 * places) {
            return None;
        }
        value = value << (8 * places) | part;
    }
    // http://5/ is a mistake and leads nowhere. 0 is this machine.
    (count > 1 || value == 0 || value >= 1 << 24).then(|| (Ipv4Addr::from(value as u32), is_plain))
}

/// `address`: what stands behind the slashes of file:///. A page that somebody has saved is in the folder of its owner.
fn leads_to_system(address: &[u8]) -> bool {
    let address = &address[address.iter().take_while(|c| matches!(c, b'/' | b'\\')).count()..];
    let address = if begins(address, "localhost/") { &address[10..] } else { address };
    let address = match address {
        [drive, b':' | b'|', b'/' | b'\\', rest @ ..] if drive.is_ascii_alphabetic() => rest,
        _ => address,
    };
    FOLDERS.iter().any(|folder| begins(address, folder) && matches!(address.get(folder.len()), None | Some(b'/' | b'\\')))
        || begins(address, "boot.ini")
        || begins(address, "flag")
}

/// `data:;base64,PD9waHA`: what stands behind the comma begins as a program or a script does. A picture may be a text of its own, `<svg` or `<?xml`.
fn holds_program(rest: &[u8]) -> bool {
    let comma = memchr(b',', rest);
    effort::spend(comma.unwrap_or(rest.len()) / 8);
    let Some(comma) = comma else { return false };
    let (kind, content) = (&rest[..comma], &rest[comma + 1..]);
    let is_picture = begins(kind, "image/");
    !is_picture
        && [&b"PD9waH"[..], b"PD9QSF", b"PD89", b"PD8g", b"PD8K", b"PHNjcmlwd", b"PFNDUklQV", b"PCU"]
            .iter()
            .any(|start| content.starts_with(start))
}

#[cfg(test)]
mod tests {
    use super::leads_inside;
    use crate::judge::effort::{is_over, limited};

    #[test]
    fn a_long_list_of_addresses_is_read_once() {
        let list = "&image=http://pictures.example/oak-table.txt".repeat(5000);
        assert!(!limited(list.len(), || leads_inside(list.as_bytes())).0);
        assert!(limited(list.len(), || (leads_inside(list.as_bytes()), is_over())).0 == (false, false));
        assert!(leads_inside(format!("{list}?").as_bytes()) && leads_inside(format!("{list}&a=http://127.0.0.1:6379/").as_bytes()));
    }

    #[test]
    fn finds_what_leads_inside() {
        let missed = [
            "oast.fun/a",
            "http://evil.example:8001/../include",
            "http://[::ffff:216.58.214.206]/",
            "http://0xd8.0x3a.0xd6.0xce/",
            "http:a@0xd8.0x3a.0xd6.0xce",
            "file:///",
            "file:///d:\\",
            "\\\\::1\\c$\\users\\default\\ntuser.dat",
            "/\\\\server\\ADMIN$\\a",
            "Mozilla/5.0 root@w63gecoroprj5um8ypnd7r6in9t0hseg3.interact.sh",
            // The machine itself, written in many ways
            "http://127.1/",
            "http://2130706433/",
            "http://0x7f000001/",
            "http://0177.0.0.1/",
            "http://0x7f.0.0.0x1/a",
            "http://0/",
            "http://0.0.0.0:3000/",
            "http://127.0.1:80",
            "http:127.0.0.1",
            "http:/127.1/a",
            "http://[::]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[0:0:0:0:0:ffff:7f00:1]/",
            "http://[::127.0.0.1]:80/",
            "https://\u{2460}\u{2461}\u{2466}.\u{24ea}.\u{24ea}.\u{2460}/",
            "http://127\u{3002}0\u{3002}0\u{3002}1/",
            "http://10.1/",
            "http://127.0.0.1/",
            "http://127.0.0.1/a/b",
            "http://root@localhost/",
            "http://127.0.0.1#@example.com/",
            "http://127.0.0.1.nip.io/",
            "http://app.127-0-0-1.sslip.io",
            "http://localtest.me/x",
            "http://user@0x7f.1/",
            "http://example.com@2130706433/",
            "//127.1/a",
            "ws://0/",
            // Services
            "http://127.0.0.1:6379/",
            "http://localhost:22",
            "http://localhost:9200/_cat/indices",
            "http://10.0.0.5:2375/v1.24/containers/json",
            "http://[::1]:11211/",
            "http://192.168.0.7:5984/_all_dbs",
            "localhost:3306",
            "http://localhost/admin/users",
            "http://127.0.0.1/server-status",
            "http://127.0.0.1:8080/manager/html",
            "http://localhost.:25/",
            "HTTP://LOCALHOST:27017/",
            // The keys of a cloud
            "http://169.254.169.254/latest/meta-data/iam/",
            "169.254.169.254",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://169.254.170.2/v2/credentials",
            "http://100.100.100.200/latest/",
            "http://[fd00:ec2::254]/",
            "http://0xa9fea9fe/",
            "http://name.example.com/latest/meta-data/",
            "url=http://169.254.169.254/&x=1",
            "http://kubernetes.default.svc/api",
            // Ways into a program
            "php://filter/convert.base64-encode/resource=index.php",
            "PHP://input",
            "expect://id",
            "phar://a.jpg/b",
            "zip://a.jpg#b",
            "compress.zlib://a",
            "gopher://127.0.0.1:6379/_INFO",
            "dict://a:11211/stat",
            "jar:http://example.com/a.jar!/b",
            "ssh2.exec://a:b@example.com/id",
            "data://text/plain;base64,YQ==",
            "data:text/plain;base64,PD9waHAgcGhwaW5mbygpOw==",
            "data:;base64,PD89YCRf",
            "data:text/html;base64,PHNjcmlwdD5h",
            "file:///etc/hosts",
            "file:///proc/1/environ",
            "file://localhost/etc/a",
            "file:///C:/Windows/a.ini",
            "file:/var/log/a",
            "netdoc:///etc/hosts",
            // Programs of somebody else
            "http://192.168.1.20/shell.txt",
            "http://203.0.113.9/a/c99.txt?",
            "https://203.0.113.9:8080/x.sh",
            "http://example.com/shell.txt?",
            "ftp://203.0.113.9/a.phtml",
            "page=http://203.0.113.9/a.txt",
            "http://203.0.113.9/a.php?",
            // Testers
            "http://a1b2.oastify.com/x",
            "x7.burpcollaborator.net",
            "http://abc.oast.fun",
            "http://10.0.0.1.nip.io/",
            "http://0.0.0.0/",
            "https://www.example.com@evil.example/",
            "//example.com@evil.example",
            "http://ann@example.com@evil.example/",
            "/\\/evil.example",
            "\\/\\/evil.example/a",
            "/%09/evil.example",
            "/\t/evil.example",
            "//%5cevil.example",
            "%2f%2fevil.example",
            "///evil.example",
            "https:///evil.example",
            "//evil.example/%2f..",
            "//evil.example/%2e%2e",
            "https://evil.example\\@www.example.com",
            "http://loc%61lhost/",
            "http://evil.example%23.example.com",
            "http://472.314.470.462/",
            "http://0o177.0.0.1/",
            "http://localhost:+11211a",
            "http://redis:6379",
            "http://unix:/var/run/docker.sock:/containers/json",
            "http://rancher-metadata/latest/",
        ]
        .into_iter()
        .filter(|text| !leads_inside(text.as_bytes()));
        assert_eq!(missed.collect::<Vec<_>>(), [""; 0]);
    }

    #[test]
    fn knows_the_addresses_of_visitors() {
        let found = [
            "http://192.168.1.10:8123/lovelace",
            "See http://192.168.1.1/ for the router",
            "http://8.8.8.8/",
            "https://example.com/a/../b",
            "http:1",
            "file:///C:/Users/ann/a.html",
            "\\\\server\\photos\\a.jpg",
            "Write to ann@interact.sh",
            "Look at interact.sh",
            "http://[2001:db8::1]/",
            "",
            ":",
            "://",
            "http://",
            "http:",
            "//",
            "a:b",
            "http://example.com/",
            "https://example.com:8443/a?b=http://example.org/",
            "//cdn.example.com/a.js",
            // Programs on somebody's own computer, and people who build something
            "http://localhost:51004/callback",
            "http://127.0.0.1:8080/oauth2redirect/a",
            "http://localhost",
            "https://localhost/",
            "http://localhost:3000/login?next=/a",
            "http://[::1]:51004/",
            "capacitor://localhost",
            "ionic://localhost",
            "http://192.168.1.1/",
            "http://10.0.0.7",
            "http://[fd00::1]/",
            "http://192.168.1.20/index.html",
            "http://10.0.0.5:8080/app",
            "http://myapp.localhost:3000/",
            "http://192.168.1.20:9090",
            "http://203.0.113.9/index.php?id=1",
            "https://example.com/ads.txt",
            "http://203.0.113.9/a.jpg",
            "https://example.com/?",
            "https://example.com/index.php?",
            "Take http://203.0.113.9/setup.exe and start it",
            // Numbers that are no addresses of machines
            "2130706433",
            "10.1",
            "127.0.0.1",
            "127.0.0.1/8",
            "0.0.0.0",
            "10.5:30",
            "12:30",
            "1:2:3",
            "http://5/",
            "5.4.3.2:80",
            "http://93.184.216.34/",
            "time 10:0",
            "http://1.2.3.4.5/",
            // Files that belong to the visitor
            "file:///C:/Users/a/page.html",
            "file:///Users/a/page.html",
            "file:///home/a/page.html",
            "file:///android_asset/www/index.html",
            "file:///var/mobile/Containers/a/index.html",
            "file:///storage/emulated/0/a.html",
            "data:image/png;base64,iVBORw0KGgo=",
            "data:image/svg+xml;base64,PHN2ZyB4bWxucz0i",
            "data:image/svg+xml;base64,PD94bWwgdmVyc2lvbj0i",
            "data:text/plain,hello",
            "data: PD9waHA",
            "wss://127.0.0.1:5900/",
            "offset:json://0",
            "a zip: //x",
            "blob:https://example.com/1-2",
            "about:blank",
            "mailto:a@example.com",
            "tel:127",
            "metadata.example.com",
            "nip.io.example.com",
            "http://hotnip.io/",
            "https://example.com/latest/news",
            "nip.io",
            "https://sslip.io",
            "Version 00.00.00.01",
            "0.0.1.5",
            "https://ann.lee@example.com/",
            "https://ann:secret@example.com/",
            "https://medium.com/@ann/a",
            "https:%2F%2Fwww.example.com",
            "\\/favicon.ico",
            "\\\\server\\share\\a.docx",
            "//cdn.example.com/a.js",
            "//*[@id=\"a\"]/div[2]",
            "37282.37284.37277.37278",
            "8%16%12%17@T",
            "https://example.com/a/../b",
            "http://example.com%2Fa%2Eb",
            "https://a:443/",
            "redis:6379",
        ]
        .into_iter()
        .filter(|text| leads_inside(text.as_bytes()));
        assert_eq!(found.collect::<Vec<_>>(), [""; 0]);
    }
}
