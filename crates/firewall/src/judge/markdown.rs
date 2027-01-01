//! Knows the harmless pieces of code that people put between backquotes when they write about programs: "Run `npm install` first".
//!
//! A shell would run such a piece. But what it does there belongs to the application, and the writer has chosen nothing of it. So only a few commands
//! count, and none that names a file, an address or a package. All else in the text is judged as it is.
use super::effort;
use memchr::memchr;

/// Commands that work on the program in the current folder, and what stands behind them. Nothing: the command alone.
const HARMLESS: [(&str, &[&str]); 20] = [
    ("bun", &["install", "run", "test"]),
    ("bundle", &["install"]),
    ("cargo", &["bench", "build", "check", "clippy", "doc", "fmt", "run", "test", "update"]),
    ("composer", &["install", "update"]),
    ("date", &[""]),
    ("docker", &["images", "ps"]),
    ("docker compose", &["", "build", "logs", "ps", "pull", "up"]),
    ("docker-compose", &["", "build", "logs", "ps", "pull", "up"]),
    (
        "git",
        &["", "add", "branch", "checkout", "commit", "diff", "fetch", "log", "merge", "pull", "push", "rebase", "show", "status", "switch"],
    ),
    ("go", &["build", "fmt", "mod tidy", "test", "vet"]),
    ("groups", &[""]),
    ("jobs", &[""]),
    ("make", &["", "all", "build", "check", "install", "lint", "test"]),
    ("mvn", &["compile", "install", "package", "test", "verify"]),
    ("npm", &["", "audit", "build", "ci", "install", "outdated", "run", "start", "test", "update"]),
    ("pip", &["", "freeze", "install -r requirements.txt", "list"]),
    ("pnpm", &["", "build", "dev", "install", "run", "start", "test"]),
    ("users", &[""]),
    ("who", &[""]),
    ("yarn", &["", "build", "dev", "install", "run", "start", "test"]),
];

/// Programs that do nothing without an argument and tell nothing about the machine. In a text about them their names stand in code: "How do I leave `vi`?"
/// Those that do tell something, as `id`, `ls` and `env`, are how somebody finds out whether a shell reads the text.
const NAMED: [&str; 86] = [
    "adduser", "apt", "apt-get", "awk", "bash", "bc", "busybox", "cat", "cd", "chmod", "chown", "chroot", "cp", "cpio", "crontab", "csh",
    "curl", "cut", "dash", "dd", "diff", "dnf", "dpkg", "echo", "egrep", "emacs", "eval", "exec", "expect", "fdisk", "gawk", "gcc", "gdb",
    "go", "grep", "gunzip", "gzip", "head", "java", "jq", "kill", "ksh", "less", "ln", "locate", "man", "mawk", "mkdir", "mkfs", "more",
    "mv", "nano", "nc", "nmap", "node", "nohup", "openssl", "passwd", "perl", "pgrep", "ping", "printf", "python", "python3", "rm", "rpm",
    "rsync", "ruby", "scp", "sed", "sftp", "sh", "sleep", "sort", "ssh", "strace", "su", "sudo", "tar", "tcsh", "tmux", "umount", "vi",
    "vim", "wget", "xterm",
];

/// Files and folders in which programs keep what somebody has set.
const SETTINGS: [&str; 16] = [
    "~/.bash_profile",
    "~/.bashrc",
    "~/.config",
    "~/.emacs",
    "~/.gitconfig",
    "~/.inputrc",
    "~/.local",
    "~/.login",
    "~/.muttrc",
    "~/.nanorc",
    "~/.profile",
    "~/.screenrc",
    "~/.tmux.conf",
    "~/.vim",
    "~/.vimrc",
    "~/.zshrc",
];

/// These take so many names of branches or services that are already there.
const NAMING: [(&str, usize); 11] = [
    ("branch", 1),
    ("checkout", 1),
    ("fetch", 2),
    ("logs", 1),
    ("merge", 1),
    ("pull", 2),
    ("push", 2),
    ("rebase", 1),
    ("show", 1),
    ("switch", 1),
    ("up", 1),
];

/// The scripts that a package usually has, also as `build:css`. Another name may be a program of the system or a file: `bun run a.js`, `npm run env`.
const SCRIPTS: [&str; 11] = ["build", "check", "coverage", "dev", "docs", "format", "lint", "preview", "start", "test", "typecheck"];

/// These say their version and end. Others take `-v` for something else, and a shell with it runs what it reads.
const VERSIONED: [&str; 16] = [
    "cargo", "composer", "docker", "git", "java", "make", "mvn", "node", "npm", "php", "pip", "pnpm", "python", "python3", "rustc", "yarn",
];
const VERSIONED_SHORT: [&str; 6] = ["docker", "node", "npm", "php", "pnpm", "yarn"];

/// These only say how, and take no value.
const OPTIONS: [&str; 17] = [
    "-a",
    "-b",
    "-d",
    "-u",
    "--all",
    "--build",
    "--check",
    "--fix",
    "--frozen-lockfile",
    "--no-cache",
    "--oneline",
    "--production",
    "--rebase",
    "--release",
    "--tags",
    "--verbose",
    "--watch",
];

/// Parts of a page that do nothing without an attribute.
const TAGS: [&str; 50] = [
    "a", "article", "aside", "b", "body", "br", "button", "canvas", "code", "dd", "details", "div", "dl", "dt", "em", "footer", "form",
    "h1", "h2", "h3", "h4", "h5", "h6", "head", "header", "hr", "html", "i", "img", "input", "label", "li", "link", "main", "meta", "nav",
    "ol", "option", "p", "pre", "section", "select", "span", "strong", "summary", "table", "td", "tr", "ul", "video",
];

/// Folders of every system. Nobody can run a folder.
const FOLDERS: [&str; 10] =
    ["/opt", "/srv", "/tmp", "/usr/bin", "/usr/lib", "/usr/local/bin", "/usr/sbin", "/var/log", "/var/www", "/var/www/html"];

/// The longest piece that is looked at.
const LONGEST: usize = 80;

/// `text` with the same word in each harmless piece of code. Nothing: it has none, or fewer than two words stand around its pieces.
pub fn without_code(text: &[u8]) -> Option<Vec<u8>> {
    let mut next = memchr(b'`', text)?;
    effort::spend(text.len() / 8);
    // Up to `read` the pieces are known, and up to `copied` the text is in `out`.
    let (mut out, mut read, mut copied, mut words) = (Vec::new(), 0, 0, 0);
    loop {
        words += count_words(&text[read..next]);
        let start = next + text[next..].iter().take_while(|c| **c == b'`').count();
        // A block of code begins with three, and stays with all that follows. So does a piece without an end.
        let Some(end) = memchr(b'`', &text[start..]).filter(|_| start == next + 1).map(|length| start + length) else { break };
        read = end + 1;
        let stands_alone =
            (next == 0 || b" \t\r\n(*_>|".contains(&text[next - 1])) && text.get(read).is_none_or(|c| b" \t\r\n.,:;!?)*_|'".contains(c));
        if stands_alone && is_harmless(&text[start..end]) {
            out.extend_from_slice(&text[copied..next]);
            // The backquotes stay: for a shell, one of them may belong to another piece.
            out.extend_from_slice(b"`code`");
            copied = read;
        }
        match memchr(b'`', &text[read..]) {
            Some(length) => next = read + length,
            None => {
                words += count_words(&text[read..]);
                break;
            }
        }
    }
    out.extend_from_slice(&text[copied..]);
    (copied > 0 && words > 1).then_some(out)
}

/// How many words of two letters and more are in a text.
fn count_words(text: &[u8]) -> usize {
    text.split(|c| !c.is_ascii_alphabetic() && *c < 0x80).filter(|word| word.len() > 1).count()
}

/// Whether what stands between two backquotes does nothing that a writer could want from somebody else's server.
fn is_harmless(code: &[u8]) -> bool {
    let Some(code) = std::str::from_utf8(code).ok().filter(|code| code.len() <= LONGEST) else { return false };
    if let Some(tag) = code.strip_prefix('<').and_then(|rest| rest.strip_suffix('>')) {
        let name = tag.strip_prefix('/').unwrap_or(tag).trim_end_matches([' ', '/']);
        return TAGS.contains(&name);
    }
    let name = ["/usr/bin/", "/usr/local/bin/", "/usr/sbin/", "/bin/", "/sbin/"]
        .iter()
        .find_map(|folder| code.strip_prefix(folder))
        .unwrap_or(code);
    if NAMED.contains(&name) || FOLDERS.contains(&code.strip_suffix('/').unwrap_or(code)) {
        return true;
    }
    // ~/.vimrc holds what somebody has set, and is no program.
    let is_path = |rest: &str| rest.bytes().all(|c| c.is_ascii_alphanumeric() || b"_-/.".contains(&c)) && !rest.contains("..");
    if SETTINGS.iter().filter_map(|name| code.strip_prefix(name)).any(|rest| rest.is_empty() || rest.starts_with('/') && is_path(rest)) {
        return !["sh", "py", "pl", "rb"].iter().any(|end| code.rsplit_once('.').is_some_and(|(_, known)| known == *end));
    }
    let is_name = |word: &str| {
        word.starts_with(|c: char| c.is_ascii_alphanumeric()) && word.bytes().all(|c| c.is_ascii_alphanumeric() || b"_-/:".contains(&c))
    };
    match code.split_once(' ') {
        Some((name, "--version")) => return VERSIONED.contains(&name),
        Some((name, "-v")) => return VERSIONED_SHORT.contains(&name),
        _ => {}
    }
    HARMLESS.iter().filter_map(|(name, orders)| Some((name, orders, code.strip_prefix(name)?))).any(|(name, orders, rest)| {
        orders.iter().any(|order| {
            let rest = if order.is_empty() { Some(rest) } else { rest.strip_prefix(' ').and_then(|rest| rest.strip_prefix(order)) };
            let Some(rest) = rest.filter(|rest| rest.is_empty() || rest.starts_with(' ') && !order.is_empty()) else { return false };
            let mut names = rest.split(' ').skip(1).filter(|word| !OPTIONS.contains(word)).enumerate();
            if *order == "run" {
                return names.all(|(n, word)| n == 0 && SCRIPTS.contains(&word.split(':').next().unwrap_or_default()) && is_name(word));
            }
            let most = NAMING.iter().find(|(known, _)| known == order).map_or(0, |(_, most)| *most);
            // git pull tmp/a would take the program of somebody else.
            let is_repository = *name == "git" && most == 2;
            names.all(|(n, word)| n < most && is_name(word) && !word.contains(':') && !(is_repository && n == 0 && word.contains('/')))
        })
    })
}

#[cfg(test)]
mod tests {
    use super::without_code;

    fn read(text: &str) -> Option<String> {
        without_code(text.as_bytes()).map(|text| String::from_utf8(text).unwrap())
    }

    #[test]
    fn knows_what_people_write_about_programs() {
        for code in [
            "npm install",
            "npm run dev",
            "npm run build:css",
            "git push origin main",
            "git push -u origin feature/x",
            "git pull --rebase",
            "git checkout -b feature/x",
            "cargo build --release",
            "docker compose up -d",
            "docker compose logs web",
            "node --version",
            "make install",
            "pip install -r requirements.txt",
            "users",
            "<b>",
            "</div>",
            "/usr/local/bin/",
            "<br />",
            "yarn",
            "vi",
            "/usr/bin/perl",
            "~/.vimrc",
            "~/.config/app/a.conf",
        ] {
            assert_eq!(read(&format!("Please run `{code}` first.")).as_deref(), Some("Please run `code` first."), "{code}");
        }
        assert_eq!(read("`npm test` fails, `foo` and `date` too; id").as_deref(), Some("`code` fails, `foo` and `code` too; id"));
    }

    #[test]
    fn leaves_what_the_writer_has_chosen() {
        for code in [
            "env -v",
            "git stash",
            "last",
            "sh -v",
            "bash --version",
            "python -v",
            "ls -v",
            "npm run env",
            "bun run uploads/a.js",
            "bun run test.js",
            "bun run reboot",
            "yarn run x:test",
            "git checkout main config.php",
            "git push a b:c",
            "id",
            "whoami",
            "ls",
            "reboot",
            "npm install evil",
            "npm install;id",
            "npm install $(id)",
            "npm run a b;id",
            "npm  install",
            "pip install evil",
            "git clone x",
            "git pull example.com:a main",
            "git pull https://example.com/a",
            "git pull tmp/a main",
            "git fetch ext::sh",
            "git rebase --exec reboot",
            "git log --output=/a",
            "cargo install evil",
            "docker run evil",
            "docker compose -f /tmp/a up",
            "make -f /tmp/a",
            "make SHELL=/tmp/a",
            "/tmp/a --version",
            "/tmp/a",
            "/usr/bin/id",
            "npm install\nid",
            "<script>",
            "<img src=x>",
            "<svg>",
            "datex",
            "npm run -c",
            "~/.local/bin/a.sh",
            "~/.config/../x",
            "/usr/bin/env",
            "/opt/a",
        ] {
            assert_eq!(read(&format!("Please run `{code}` first.")), None, "{code}");
        }
        // It does not stand alone, nobody has written around it, or it is no piece of its own.
        for text in [
            "dear friend x`users`",
            "dear friend `users`x",
            "dear friend $`users`",
            "`users`",
            "a `users`",
            "```\nnpm install\n``` dear friend",
            "dear friend `users",
        ] {
            assert_eq!(read(text), None, "{text}");
        }
    }
}
