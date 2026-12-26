//! What the command line asks for.
use crate::{USUAL, epoll, fail, log, net, read, setup::Live};
use config::{
    model::Address,
    report::{self, Checked},
    tree::{At, Fix, Problem, nearest},
};
use std::{
    cell::RefCell,
    ffi::{CString, OsStr, OsString},
    fmt::{Display, Write as _},
    fs::File,
    io::{self, ErrorKind, Write as _},
    net::ToSocketAddrs,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    process,
};

use Run::{Later, Now};

enum Run {
    /// It says whether all is well.
    Now(fn(&mut Asked) -> bool),
    /// It is not there yet, and this works today.
    Later(&'static str),
}

/// The words behind `jetgate`: what may follow, what `help` says, and what happens.
/// The first line is for the list of all commands.
const COMMANDS: &[(&str, &str, &str, Run)] = &[
    (
        "check",
        "[PATH] [--all] [--json]",
        "Says whether a configuration is right, and what to change if it is not.
It does all that a start does, except opening ports, and changes nothing. The answer 0 means that jetgate starts with it.
PATH is a file or a folder, in the language of jetgate, nginx or Angie.
--all shortens nothing, and --json is for editors and scripts.",
        Now(check),
    ),
    (
        "explain",
        "URL [PATH]",
        "Says which site answers an address, and with what.
For example: jetgate explain https://example.org/shop/",
        Now(explain),
    ),
    (
        "words",
        "[NAME]",
        "Shows the words of a configuration, each with an example.
With a name, only those that have to do with it: jetgate words certificate",
        Now(|asked| tell(&report::words(asked.word().as_deref()))),
    ),
    (
        "values",
        "[NAME]",
        "Shows what can stand in braces in a configuration, like {host}.
With a name, only those that have to do with it: jetgate values client",
        Now(|asked| tell(&report::values(asked.word().as_deref()))),
    ),
    ("help", "[COMMAND]", "Shows this list, or more about one command.", Now(help)),
    ("version", "", "Says which version this is. More about it and this machine: jetgate -V", Now(|_| tell(&format!("{VERSION}\n")))),
    ("reload", "", "Takes over a changed configuration while visitors stay connected.", Later(AGAIN)),
    ("restart", "", "Ends the running server and starts it again.", Later(AGAIN)),
    ("stop", "", "Ends the running server.", Later(END)),
    ("quit", "", "Ends the running server once its visitors have their answers.", Later(END)),
    (
        "reopen",
        "",
        "Opens the logs again after they were moved.",
        Later("Today, write \"copytruncate\" into the file of logrotate, and jetgate goes on in the same log."),
    ),
    ("status", "", "Says how the running server is.", Later("Today, see whether it runs with: pgrep -a jetgate")),
    (
        "convert",
        "[PATH]",
        "Writes a configuration of nginx or Angie in the words of jetgate.",
        Later("Today, jetgate reads such files as they are. See how it understands them with: jetgate check PATH"),
    ),
    (
        "certificates",
        "",
        "Shows the certificates and how long they are good.",
        Later("Today, see it for one file with: openssl x509 -noout -subject -enddate -in FILE"),
    ),
    (
        "members",
        "[GROUP]",
        "Shows the members of a group, and takes one out for a while.",
        Later("Today, take it out of the group in the configuration, and start jetgate again."),
    ),
    (
        "rules",
        "[FILE]",
        "Takes over new rules for the firewall, or goes back to those before.",
        Later("Today, name your own rules in the configuration. See how with: jetgate words rules"),
    ),
];

const AGAIN: &str =
    "Today, look at the configuration with \"jetgate check\", end the server with \"pkill -x jetgate\", and start it again.";
const END: &str = "Today, end it with: pkill -x jetgate";

/// What nginx has behind `-s`.
const SIGNALS: &[&str] = &["reload", "quit", "stop", "reopen"];

const VERSION: &str = concat!("jetgate ", env!("CARGO_PKG_VERSION"));

/// What stands on the command line.
#[derive(Default)]
struct Asked {
    /// The name that the program was started with.
    name: String,
    /// Everything that is no option.
    free: Vec<OsString>,
    file: Option<PathBuf>,
    folder: Option<PathBuf>,
    /// The lines behind `-g`.
    given: String,
    signal: Option<String>,
    is_help: bool,
    /// `-t` and `-T`, and `-q` for them.
    is_test: bool,
    is_dump: bool,
    is_quiet: bool,
    all: bool,
    json: bool,
}

/// A configuration that was read.
struct Found {
    path: PathBuf,
    /// Where its relative paths start.
    base: PathBuf,
    checked: Checked,
    /// A folder without a configuration, which is shown as it is.
    shown: Option<String>,
}

/// Does what the command line asks for. Only a start comes back from here, with where relative paths start and the folder that is shown.
pub fn run() -> (PathBuf, Live, Option<String>) {
    let mut asked = Asked::read(std::env::args_os());
    if let Some((name, takes, _, run)) = asked.command() {
        for (is_there, option) in [(asked.all, "--all"), (asked.json, "--json")] {
            if is_there && !takes.contains(option) {
                refuse(format_args!("Only \"jetgate check\" takes {option}, not \"jetgate {name}\"."));
            }
        }
        if let (true, Now(_), Some(more)) = (takes.is_empty(), run, asked.free.first()) {
            refuse(format_args!("Nothing can follow \"jetgate {name}\", so leave out \"{}\".", more.to_string_lossy()));
        }
        match run {
            Now(run) => process::exit(i32::from(!run(&mut asked))),
            Later(today) => refuse(format_args!("\"jetgate {name}\" comes with a later version. {today}")),
        }
    }
    if asked.all || asked.json {
        refuse("--all and --json belong to a check: jetgate check --all");
    }
    let mut found = asked.find();
    if let Some(live) = found.prepare(false) {
        // Whoever has written "daemon on" waits for a prompt that does not come.
        let stays = found.checked.notes.iter().find(|note| note.text == config::nginx::STAYS);
        stays.into_iter().for_each(|note| eprintln!("{}: {}", found.checked.sources.place(note.at), note.text));
        return (found.base, live, found.shown);
    }
    fail(found.checked.report(&found.path, false).trim_end())
}

/// Something is wrong with the command itself.
fn refuse(message: impl Display) -> ! {
    eprintln!("{message}");
    process::exit(2)
}

/// Writes to the standard output. Whoever has closed it has seen enough.
fn tell(text: &str) -> bool {
    let _ = io::stdout().write_all(text.as_bytes());
    true
}

impl Asked {
    fn read(mut args: impl Iterator<Item = OsString>) -> Self {
        let mut asked = Self::default();
        let name = args.next().unwrap_or_default();
        asked.name = Path::new(&name).file_name().unwrap_or_default().to_string_lossy().into_owned();
        while let Some(arg) = args.next() {
            let text = arg.to_string_lossy().into_owned();
            match &*text {
                "--all" => asked.all = true,
                "--json" => asked.json = true,
                "--help" => asked.is_help = true,
                "--version" => process::exit(i32::from(!tell(&format!("{VERSION}\n")))),
                long if long.starts_with("--") => {
                    let near = nearest(long, ["--all", "--json", "--help", "--version"]);
                    refuse(format_args!(
                        "jetgate has no option {long}. {}",
                        near.map_or(ALL.to_owned(), |near| format!("Did you mean: {near}"))
                    ));
                }
                short if short.len() > 1 && short.starts_with('-') => asked.letters(&arg.as_bytes()[1..], &mut args),
                _ => asked.free.push(arg),
            }
        }
        asked
    }

    /// The options of nginx. They may stand together, and a text may follow at once: `-tq`, `-cFILE`.
    fn letters(&mut self, mut rest: &[u8], args: &mut impl Iterator<Item = OsString>) {
        while let [letter, behind @ ..] = rest {
            rest = behind;
            match letter {
                b'h' | b'?' => self.is_help = true,
                b't' => self.is_test = true,
                b'T' => (self.is_test, self.is_dump) = (true, true),
                b'q' => self.is_quiet = true,
                b'v' | b'V' => {
                    eprintln!("{VERSION}{}", if *letter == b'V' { machine() } else { String::new() });
                    process::exit(0);
                }
                b'c' | b'p' | b'g' | b's' => {
                    let text = if rest.is_empty() { args.next() } else { Some(OsStr::from_bytes(rest).to_owned()) };
                    match (letter, text) {
                        (b'c', Some(file)) => self.file = Some(file.into()),
                        (b'p', Some(folder)) => self.folder = Some(folder.into()),
                        (b'g', Some(lines)) => self.given += &(lines.to_string_lossy() + "\n"),
                        (b's', Some(signal)) => self.signal = Some(signal.to_string_lossy().into_owned()),
                        (b'c', None) => refuse("-c needs a file: jetgate -c /etc/nginx/nginx.conf"),
                        (b'p', None) => refuse("-p needs the folder where paths start: jetgate -p /etc/nginx -c nginx.conf"),
                        (b'g', None) => refuse("-g needs lines of a configuration: jetgate -g \"worker_processes 2;\""),
                        _ => refuse(format_args!("-s needs one of these words: {}", SIGNALS.join(", "))),
                    }
                    return;
                }
                _ => refuse(format_args!("jetgate has no option -{}. {ALL}", char::from(*letter))),
            }
        }
    }

    /// What has to be done, if it is not a start. Its word is no longer among the free ones then.
    fn command(&mut self) -> Option<&'static (&'static str, &'static str, &'static str, Run)> {
        let known = |word: &str| COMMANDS.iter().find(|(name, ..)| *name == word);
        if self.is_help {
            self.free.retain(|word| word != "help");
            return known("help");
        }
        if let Some(signal) = &self.signal {
            if !SIGNALS.contains(&&**signal) {
                let near = nearest(signal, SIGNALS.iter().copied()).map(|near| format!("Did you mean: jetgate -s {near}"));
                let all = || format!("It takes one of these words: {}", SIGNALS.join(", "));
                refuse(format_args!("-s does not know \"{signal}\". {}", near.unwrap_or_else(all)));
            }
            return known(signal);
        }
        if self.is_test {
            self.free.retain(|word| word != "check");
            return known("check");
        }
        let word = self.free.first()?.to_string_lossy().into_owned();
        let is_there = Path::new(&self.free[0]).exists();
        if let Some(command) = known(&word) {
            if is_there {
                eprintln!("There is also a file or folder named {word} here. If you mean that one: jetgate ./{word}");
            }
            self.free.remove(0);
            return Some(command);
        }
        if is_there || word.contains(['/', '.']) {
            return None;
        }
        if matches!(&*word, "start" | "run") {
            refuse(format_args!("jetgate has no command \"{word}\", because it starts without one: jetgate [FILE|FOLDER]"));
        }
        match nearest(&word, COMMANDS.iter().map(|(name, ..)| *name)) {
            Some(near) => refuse(format_args!("jetgate has no command \"{word}\". Did you mean: jetgate {near}")),
            None => refuse(format_args!("There is no command \"{word}\", and no file or folder with this name. {ALL}")),
        }
    }

    /// The only word that may follow.
    fn word(&mut self) -> Option<String> {
        let word = self.free.pop().map(|word| word.to_string_lossy().into_owned());
        if let Some(more) = self.free.first() {
            refuse(format_args!("One word is enough here, and \"{}\" is one more.", more.to_string_lossy()));
        }
        word
    }

    /// Reads the configuration that is asked for, or the usual one.
    fn find(&self) -> Found {
        let mut named = self.file.iter().map(PathBuf::as_path).chain(self.free.iter().map(Path::new));
        let file = named.next();
        if let (Some(file), Some(other)) = (file, named.next()) {
            refuse(format_args!("jetgate reads one configuration, and here are two: {} and {}", file.display(), other.display()));
        }
        let whole = |path: &Path| std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
        let mut folder = self.folder.as_deref().map(whole);
        // Whoever calls us by the name of another server means its files.
        let usual = match &*self.name {
            "nginx" => "/etc/nginx/nginx.conf",
            "angie" => "/etc/angie/angie.conf",
            _ => USUAL,
        };
        let built = Path::new("/usr/local/nginx");
        if self.name == "nginx" && file.is_none() && !Path::new(usual).exists() && built.join(INNER).exists() {
            folder = folder.or(Some(built.to_path_buf()));
        }
        let path = match (file, &folder) {
            (Some(file), Some(folder)) => folder.join(file),
            (Some(file), None) => whole(file),
            (None, Some(folder)) => Some(folder.join(INNER)).filter(|file| file.exists()).unwrap_or_else(|| folder.clone()),
            (None, None) => PathBuf::from(usual),
        };
        let (base, checked, shown) = read(&path, &self.given);
        Found { path, base: folder.unwrap_or(base), checked, shown }
    }
}

/// Where nginx has its configuration if it was built from its sources.
const INNER: &str = "conf/nginx.conf";

const ALL: &str = "See all with: jetgate help";

impl Found {
    /// Does what comes before the ports are opened. What goes wrong is a problem like the others. A check creates no files.
    fn prepare(&mut self, is_check: bool) -> Option<Live> {
        if !self.checked.is_fine() {
            return None;
        }
        let mut config = self.checked.config.take()?;
        if let Err(e) = std::env::set_current_dir(&self.base) {
            let text = format!("the folder {} cannot be entered: {e}", self.base.display());
            self.checked.problems.push(Problem::new(At::default(), text, Fix::Do("Write the path of another folder.".to_owned())));
            return None;
        }
        let mut wrong = String::new();
        if is_check {
            for log in &mut config.logs {
                let path = self.base.join(std::mem::replace(&mut log.path, "/dev/null".into()));
                let error = can_write(&path).err();
                error.iter().for_each(|e| wrong += &(log::trouble(&path, e) + "\n"));
            }
        }
        let seen = RefCell::new(Vec::new());
        let sources = &self.checked.sources;
        let live = Live::new(config, &self.base, &|at| {
            seen.borrow_mut().push(at);
            sources.place(at)
        });
        match &live {
            Ok(live) if is_check => addresses(live, &self.base, &mut wrong),
            Ok(_) => {}
            Err(text) => wrong += text,
        }
        self.checked.problems = problems(&wrong, &seen.into_inner(), &|at| sources.place(at));
        live.ok().filter(|_| self.checked.is_fine())
    }
}

/// Finds out whether there is a place for each address, without opening it.
fn addresses(live: &Live, base: &Path, wrong: &mut String) {
    for listener in &live.config.listeners {
        let (what, error, cure) = match &listener.address {
            Address::Ip(..) => continue,
            Address::Name(name, port) => {
                let error = (&**name, *port).to_socket_addrs().err();
                (format!("{name}:{port}"), error, "Write an address of this machine. See them with: ip -brief address")
            }
            Address::Unix(path) => {
                let path = base.join(path);
                (
                    format!("unix:{}", path.display()),
                    can_create(&path).err(),
                    "Its folder has to be there, and jetgate has to be allowed to write in it",
                )
            }
        };
        error.iter().for_each(|e| _ = writeln!(wrong, "cannot listen on {what}: {e}. {cure}"));
    }
}

/// Takes a text with several problems apart. Each line has its place first, if there is one, and the cure after the cause.
fn problems(text: &str, seen: &[At], place: &dyn Fn(At) -> String) -> Vec<Problem> {
    let mut all: Vec<Problem> = Vec::new();
    for line in text.lines() {
        let found = seen.iter().find_map(|at| Some((*at, line.strip_prefix(&place(*at))?.strip_prefix(": ")?)));
        let (at, text) = found.unwrap_or((At::default(), line));
        let (cause, cure) = text.split_once(". ").unwrap_or((text, "Correct this, or take it out of the configuration."));
        let problem = Problem::new(at, cause, Fix::Do(cure.to_owned()));
        if !all.contains(&problem) {
            all.push(problem);
        }
    }
    all
}

/// Whether a file can be written, without creating it.
fn can_write(path: &Path) -> io::Result<()> {
    match File::options().append(true).open(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => can_create(path),
        other => other.map(|_| ()),
    }
}

/// Whether the folder of this file takes new ones.
fn can_create(path: &Path) -> io::Result<()> {
    let folder = CString::new(path.parent().unwrap_or(path).as_os_str().as_bytes())?;
    // SAFETY: the text ends with a zero, and lives until the call is over.
    match unsafe { libc::faccessat(libc::AT_FDCWD, folder.as_ptr(), libc::W_OK | libc::X_OK, libc::AT_EACCESS) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

fn check(asked: &mut Asked) -> bool {
    let mut found = asked.find();
    let live = found.prepare(true);
    found.checked.config = live.map(|live| live.config);
    let is_fine = found.checked.is_fine();
    if asked.json {
        tell(&(found.checked.json() + "\n"));
        return is_fine;
    }
    if asked.is_dump {
        found.checked.files().iter().for_each(|(path, text)| _ = tell(&format!("# configuration file {}:\n{text}\n", path.display())));
    }
    let mut report = found.checked.report(&found.path, asked.all);
    if !asked.is_test {
        return tell(&report) && is_fine;
    }
    // Scripts look for these words of nginx, and there.
    let end = if is_fine { "syntax is ok, test is successful" } else { "test failed" };
    let _ = writeln!(report, "configuration file {} {end}", found.path.display());
    if !(is_fine && asked.is_quiet) {
        eprint!("{report}");
    }
    is_fine
}

fn explain(asked: &mut Asked) -> bool {
    if asked.free.is_empty() {
        refuse("Which address? For example: jetgate explain https://example.org/");
    }
    let url = asked.free.remove(0);
    let found = asked.find();
    if found.checked.config.is_none() {
        fail(found.checked.report(&found.path, false).trim_end());
    }
    match report::explain(&found.checked, &url.to_string_lossy()) {
        Ok(text) => tell(&text),
        Err(text) => fail(text),
    }
}

fn help(asked: &mut Asked) -> bool {
    if let Some(word) = asked.word() {
        let Some((name, takes, about, run)) = COMMANDS.iter().find(|(name, ..)| *name == word) else {
            let near = nearest(&word, COMMANDS.iter().map(|(name, ..)| *name));
            let near = near.map_or(ALL.to_owned(), |near| format!("Did you mean: jetgate help {near}"));
            refuse(format_args!("jetgate has no command \"{word}\". {near}"));
        };
        let later = if let Later(today) = run { format!("\nThis comes with a later version. {today}\n") } else { String::new() };
        return tell(&format!("jetgate {name} {takes}\n\n{about}\n{later}"));
    }
    let mut out = format!("{VERSION}, a web server\n\n{START}\n");
    let mut later = Vec::new();
    for (name, takes, about, run) in COMMANDS {
        match run {
            Now(_) => _ = writeln!(out, "  {:<32}{}", format!("{name} {takes}"), about.lines().next().unwrap_or_default()),
            Later(_) => later.push(*name),
        }
    }
    let _ = writeln!(out, "\n{OPTIONS}\nThese come with a later version, and say what works today: {}", later.join(", "));
    tell(&out)
}

const START: &str = "jetgate [FILE|FOLDER]
  Starts the server with this configuration. It may be one of nginx or Angie.
  Without a name it is the one in /etc/jetgate, and a folder without a configuration is shown on http://localhost:8080.

jetgate COMMAND";

const OPTIONS: &str = "The options of nginx work too:
  -t             The same as check. -q says nothing if all is well, and -T shows every file that was read.
  -c FILE        The configuration.
  -p FOLDER      Where -c and the paths in the configuration start.
  -g \"LINES\"     Lines that count before the first one of the configuration.
  -s SIGNAL      reload, quit, stop or reopen, with a later version.
  -v, -V         The version, and more about it and this machine.
";

/// What the server is made of, and what it finds here.
fn machine() -> String {
    let lock = include_str!("../../../Cargo.lock");
    let version = |name: &str| {
        let start = format!("name = \"{name}\"\nversion = \"");
        lock.split_once(&start).and_then(|(_, rest)| rest.split('"').next()).unwrap_or_default()
    };
    let ways = epoll::why().map_or("io_uring, because this kernel has all of it that jetgate needs".to_owned(), |why| {
        format!("epoll instead of io_uring: {why}")
    });
    let about = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let model = about.lines().find_map(|line| line.strip_prefix("model name")?.split_once(": ")).map_or("unknown", |(_, name)| name);
    format!(
        "\nTLS: rustls {} with aws-lc-rs {}\nInput and output: {ways}\nProcessor: {model} ({}), {} for jetgate",
        version("rustls"),
        version("aws-lc-rs"),
        std::env::consts::ARCH,
        report::count(net::cores().len(), "core")
    )
}
