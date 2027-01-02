//! What the command line asks for.
mod allow;
mod completion;
mod explain;
mod top;
mod trust;
mod why;

use crate::{
    USUAL, careless,
    control::{self, Server},
    epoll, fail, guard, guide,
    handover::{Line, Program},
    keeper,
    keeper::changes::{self, Files},
    knock, log, login, mates, net,
    rights::Rights,
    setup::{self, Live},
    systemd,
    why::Quotes,
};
use config::{
    model::Address,
    nginx::IN_PREFIX,
    report::{self, Checked, Own},
    tree::{At, Fix, Problem, nearest},
};
use std::{
    cell::RefCell,
    ffi::{OsStr, OsString},
    fmt::{Display, Write as _},
    io::{self, Write as _},
    net::ToSocketAddrs,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    process,
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

/// Does what a command asks for, and says whether all is well.
type Run = fn(&mut Asked) -> bool;

/// The words behind `jetgate`: what may follow, what `help` says, and what happens.
/// The first line is for the list of all commands. The Tab key offers the options, the words in small letters and files for a PATH.
const COMMANDS: &[(&str, &str, &str, Run)] = &[
    (
        "setup",
        "[DOMAIN] [WHAT] [--yes]",
        "Sets up a site, step by step, and starts the server.
It finds the applications of this machine by itself, shows what it is about to do, and changes nothing before somebody agrees.
WHAT is a port, an address or a folder. With both, it asks nothing: jetgate setup shop.example.com 3000
With the configuration of another server, it moves all sites of that one here: jetgate setup /etc/nginx/nginx.conf
--yes agrees to everything, for scripts.",
        |asked| {
            let words: Vec<_> = asked.free.iter().map(|word| word.to_string_lossy().into_owned()).collect();
            guide::run(&words, asked.yes)
        },
    ),
    (
        "check",
        "[PATH] [-q] [--all] [--json]",
        "Says whether a configuration is right, and what to change if it is not.
It does all that a start does, except opening ports, and changes nothing. The answer 0 means that jetgate starts with it.
PATH is a file or a folder, in the language of jetgate, nginx, Angie, OpenResty, Apache, HAProxy or Caddy.
-q skips the success message. -T shows the files that jetgate read. --all shows every message in full.
--json prints just the result in JSON, even with -q or -T.",
        check,
    ),
    (
        "explain",
        "URL [PATH] [--from ADDRESS] [--method METHOD] [--header \"NAME: VALUE\"]",
        "Says which site answers an address, and with what.
For example: jetgate explain https://example.org/shop/
With one of the three options it says what happens to this one visitor, and which line of the configuration decides.
For example: jetgate explain https://example.org/admin --from 203.0.113.7
It tries the request with the configuration as it stands in the files, also before a reload. No server has to run, no application is
asked, and nothing is counted or logged. --from alone means GET, and --header may stand several times.",
        explain,
    ),
    (
        "words",
        "[NAME]",
        "Shows the words of a configuration, each with an example.
With a name, only those that have to do with it: jetgate words certificate",
        |asked| tell(&report::words(asked.word().as_deref())),
    ),
    (
        "values",
        "[NAME]",
        "Shows what can stand in braces in a configuration, like {host}.
With a name, only those that have to do with it: jetgate values client",
        |asked| tell(&report::values(asked.word().as_deref())),
    ),
    ("help", "[COMMAND]", "Shows this list, or more about one command.", help),
    ("version", "", "Says which version this is. More about it and this machine: jetgate -V", |_| tell(&format!("{VERSION}\n"))),
    (
        "reload",
        "[PATH]",
        "Takes over a changed configuration while visitors stay connected.
Changes to \"workers\" and \"user\" take effect after \"jetgate restart\".
If something is wrong with it, this says what, and the server goes on as before.
PATH is only needed if several servers run: it is the configuration of the one that is meant.",
        |asked| order(asked, "reload"),
    ),
    (
        "changes",
        "[NUMBER] [PATH]",
        "Lists saved configurations and backups, newest first, with the time, user and files that changed.
For example, jetgate changes 12 compares change 12 with the previous entry.",
        changes,
    ),
    (
        "back",
        "NUMBER [PATH] [--try]",
        "Puts the files of an earlier configuration back and takes it over, while visitors stay connected.
For example: jetgate back 12. The numbers are in \"jetgate changes\".
If that configuration does not work any more, this says why, the files are as before, and the server goes on as before.
--try only shows what would change. Keys and password files are never copied, and stay as they are.",
        back,
    ),
    (
        "why",
        "[NUMBER] [PATH] [--json]",
        "Names what has refused a visitor: the line of the configuration, the reason, and what to write if that was a mistake.
The number stands on the page that the visitor sees, as \"Reference number\". For example: jetgate why 4 821 093
Without a number it lists the last 20 refusals. Each one is kept for 30 days. --json is for scripts.",
        why::why,
    ),
    (
        "allow",
        "[NUMBER] [PATH] [--try] [--yes] [--json]",
        "Lets a request through that the firewall has refused by mistake. For example: jetgate allow 4 821 093
It shows what the rule has found, asks where this should be let through, and holds at once. Everything else is refused as before.
Without a number it lists all exceptions. They stand in \"allowed.rules\" beside the configuration, and \"jetgate back\" undoes them.
--try only shows the lines, --yes writes the first suggestion without a question, and --json is for scripts.",
        allow::allow,
    ),
    (
        "restart",
        "[PATH]",
        "Starts the program again, for example a new version, and has it take over from the running one.
The new process accepts new connections. The previous process finishes requests already in progress.
If the new process cannot start or stops within 10 seconds, the previous one continues.
Use \"jetgate restart\" after changing \"workers\" or \"user\". Other configuration changes need only \"jetgate reload\".",
        |asked| order(asked, "restart"),
    ),
    (
        "stop",
        "[PATH]",
        "Ends the running server.
Nobody gets in any more, and whoever is there has 5 seconds for the rest of an answer. It comes back when the server is gone.",
        |asked| order(asked, "stop"),
    ),
    (
        "quit",
        "[PATH]",
        "Ends the running server once its visitors have their answers.
It takes as long as \"finish-within\" in the configuration allows. Say \"jetgate stop\" to be done sooner.",
        |asked| order(asked, "quit"),
    ),
    (
        "reopen",
        "[PATH]",
        "Opens the logs again after they were moved.
In a file of logrotate it stands behind postrotate, and \"delaycompress\" is not needed: once this is done, nobody writes to the old file.",
        |asked| order(asked, "reopen"),
    ),
    (
        "purge",
        "ADDRESS [PATH]",
        "Takes a page out of the cache, so that the next visitor gets a new one.
For example: jetgate purge https://example.org/news/today
A star at the end stands for all that begin so: jetgate purge 'https://example.org/news/*'
With \"cache-key\" in the configuration, write the key of the page instead of its address. For the whole cache: jetgate purge '*'",
        purge,
    ),
    (
        "status",
        "[PATH]",
        "Says how the running server is.
The answer is 0 if it runs, and 3 if it does not.",
        |asked| order(asked, "status"),
    ),
    (
        "convert",
        "PATH",
        "Writes a configuration of another server in the words of jetgate.
For example: jetgate convert /etc/nginx/nginx.conf > jetgate.conf
PATH is a file or a folder of nginx, Angie, OpenResty, Apache, HAProxy or Caddy. Nothing in it changes, and jetgate also starts with it as it is.
The result is one file with everything that PATH includes. Paths begin with / in it, so it may lie in any folder.",
        convert,
    ),
    (
        "certificates",
        "[PATH]",
        "Shows how long the certificate of each name is good, and who renews it.
It asks the running server, so this is what visitors get. The answer is 0 if all is well, and 1 if one is missing, has ended or
ends soon, for whoever watches over the server.",
        |asked| show(asked, "certificates", "certificates"),
    ),
    (
        "trust",
        "[show | remove] [PATH]",
        "Has the browsers of this machine accept the certificates that jetgate makes itself, as for https://shop.localhost
It adds the authority of this server to the list of the system and to those of your Firefox and Chrome. This authority can only vouch
for names such as shop.localhost and nas.lan and for private addresses, and for no site on the internet.
show prints its certificate, for phones and other computers. remove takes it out of all these lists again.",
        trust::trust,
    ),
    (
        "top",
        "[PATH] [--once] [--json]",
        "Shows whether all is well, and what each site does at this moment: requests, errors, and how long answers take.
What is wrong stands first: applications that are down, sites with errors, certificates. Below are the busiest sites and the last
refusals, each with its number for \"jetgate why\". It changes every second, and q ends it.
--once shows it once, and --json is for scripts. Both take a second, and their answer is 0 if all is well, and 1 if not.",
        top::top,
    ),
    (
        "apps",
        "[PATH] [--json]",
        "Shows the applications behind the server: which of them are well, and what they work on.
The answer is 0 if each group has one that can answer, and 1 if not, for whoever watches over the server. --json is for scripts.",
        |asked| show(asked, "apps", if asked.json { "apps json" } else { "apps" }),
    ),
    (
        "pause",
        "ADDRESS [PATH] [--wait [TIME]] [--end] [--force]",
        "Sends no new requests to an application, for example before it gets a new version.
For example: jetgate pause 10.0.0.5:8080 --wait 5m
The others in its group answer instead, and what it works on already goes on. --wait comes back once nothing is under way there any
more, or after this time with the answer 1. It stays paused, also when the server starts again, until: jetgate resume ADDRESS
--end closes what is still under way there, WebSockets too, so that everybody comes back to another one. With --wait 30s --end it does so
after this time.
The last one that can answer is only paused with --force. The port is enough for an ADDRESS if no other application has it.",
        pause,
    ),
    (
        "resume",
        "ADDRESS [PATH] [--wait [TIME]]",
        "Sends requests to an application again that was paused. --wait comes back once it can answer.",
        resume,
    ),
    (
        "cluster-key",
        "",
        "Prints a new key for a cluster: several servers that share their limits and purges.
For example: jetgate cluster-key > /etc/jetgate/cluster.key
Each server needs the same file, and nobody else should be able to read it. The line \"cluster\" in the configuration names it.",
        |_| tell(&cluster_key()),
    ),
    (
        "rules",
        "[now | back | off | on] [PATH] [--json]",
        "Shows which version of the engine rules or the OWASP rules is in use, which one is on trial, and whether newer ones are asked for.
now asks for newer ones at once. back uses the version before again, and the present one is not taken a second time.
off ends the asking, and on begins it again. --json is for scripts.",
        rules,
    ),
    (
        "try",
        "[FILE | SITE...] [--json]",
        "Shows how jetgate would answer for the sites of nginx, Apache, Caddy and other web servers of this machine. It changes nothing.
It finds these servers by itself, answers for their sites beside them on ports that only this machine reaches, and compares status,
headers and content of the first page, of the files and pages that it names, and of what visitors have asked for most.
The answer is 0 if all of it is the same, and 1 if not. --json lists every address, for scripts.",
        |asked| {
            let words: Vec<_> = asked.free.iter().map(|word| word.to_string_lossy().into_owned()).collect();
            guide::attempt::run(&words, asked.json)
        },
    ),
    (
        "switch",
        "[FILE | SITE...] [--all] [--yes] [--json], switch back",
        "Moves sites from nginx, Apache, Caddy and other web servers of this machine to jetgate.
It finds these servers by itself and lists their sites. You tick those that should move, see what will happen, and agree to it.
Afterwards it compares the answers, and takes all of it back if a site answers worse than before. The files of the other servers stay
as they are, and \"jetgate switch back\" returns to them at any time.
Without questions: jetgate switch --all --yes, or with the names of sites: jetgate switch shop.example.com --yes",
        |asked| {
            let words: Vec<_> = asked.free.iter().map(|word| word.to_string_lossy().into_owned()).collect();
            guide::switch::run(&guide::switch::Wish { words: &words, all: asked.all, is_agreed: asked.yes, json: asked.json })
        },
    ),
    (
        "completion",
        "bash | zsh | fish",
        "Prints the script with which the Tab key of a shell completes commands, options and file names.
For example: jetgate completion bash > /etc/bash_completion.d/jetgate
The packages contain it for all three shells, so this is for a program that was built from source.",
        completion::completion,
    ),
];

/// What nginx has behind `-s`.
const SIGNALS: &[&str] = &["reload", "quit", "stop", "reopen"];

const VERSION: &str = concat!("jetgate ", env!("CARGO_PKG_VERSION"));

/// What stands on the command line.
#[derive(Default)]
pub struct Asked {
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
    /// `-t`, `-T` and `-q` for configuration checks.
    is_test: bool,
    is_dump: bool,
    is_quiet: bool,
    all: bool,
    json: bool,
    /// One picture instead of one that changes.
    once: bool,
    force: bool,
    end: bool,
    /// Only shows what would happen.
    is_try: bool,
    /// The visitor and the request that `explain` tries.
    from: Option<String>,
    method: Option<String>,
    headers: Vec<String>,
    yes: bool,
    /// Whether to wait until something is over, and for how long at most.
    wait: Option<Option<Duration>>,
}

/// The options with a name. The command that takes one says so.
const NAMED: [&str; 13] =
    ["--all", "--json", "--once", "--wait", "--force", "--end", "--yes", "--try", "--from", "--method", "--header", "--help", "--version"];

/// Where a configuration is, and what the command line says about it.
#[derive(Clone)]
pub struct Place {
    pub path: PathBuf,
    /// The folder behind `-p`.
    folder: Option<PathBuf>,
    /// Lines that count before those of the files.
    given: String,
}

/// A configuration that was read.
pub struct Found {
    pub path: PathBuf,
    /// Where its relative paths start.
    pub base: PathBuf,
    pub checked: Checked,
    /// A folder without a configuration, which is shown as it is.
    pub shown: Option<String>,
}

/// All that a server needs to start.
pub struct Start {
    pub place: Place,
    /// What the configuration was read from.
    pub files: Option<Files>,
    /// The same without the sites of containers, if these may bring any.
    pub own: Option<Own>,
    pub base: PathBuf,
    pub live: Live,
    /// The folder that is shown because it has no configuration.
    pub shown: Option<String>,
    pub program: Program,
    /// It was called as nginx is, and goes to the background as nginx does.
    pub is_daemon: bool,
    /// Where it writes its messages in the background.
    pub messages: Option<PathBuf>,
    /// Who waits in the foreground until the server is ready.
    pub caller: Option<Line>,
}

/// Does what the command line asks for. Only a start comes back from here.
pub fn run() -> Asked {
    let mut asked = Asked::read(std::env::args_os());
    let given = [
        (asked.all, "--all"),
        (asked.json, "--json"),
        (asked.once, "--once"),
        (asked.wait.is_some(), "--wait"),
        (asked.force, "--force"),
        (asked.end, "--end"),
        (asked.is_try, "--try"),
        (asked.from.is_some(), "--from"),
        (asked.method.is_some(), "--method"),
        (!asked.headers.is_empty(), "--header"),
        (asked.yes, "--yes"),
    ];
    let mut given = given.iter().filter(|(is_there, _)| *is_there).map(|(_, option)| *option);
    let who = |option: &str| {
        let all = COMMANDS.iter().filter(|(_, takes, ..)| takes.contains(option)).map(|(name, ..)| format!("\"jetgate {name}\""));
        let all = all.collect::<Vec<_>>().join(", ");
        all.rsplit_once(", ").map_or_else(|| all.clone(), |(rest, last)| format!("{rest} and {last}"))
    };
    if let Some((name, takes, _, run)) = asked.command() {
        if let Some(option) = given.find(|option| !takes.contains(option)) {
            refuse(format_args!("\"jetgate {name}\" does not take {option}. This belongs to {}.", who(option)));
        }
        if let (true, Some(more)) = (takes.is_empty(), asked.free.first()) {
            refuse(format_args!("Nothing can follow \"jetgate {name}\", so leave out \"{}\".", more.to_string_lossy()));
        }
        process::exit(i32::from(!run(&mut asked)));
    }
    if let Some(option) = given.next() {
        refuse(format_args!("A start does not take {option}. This belongs to {}.", who(option)));
    }
    asked
}

/// Reads the configuration that the command line names.
fn start(asked: &Asked) -> Start {
    let program = Program::of_this();
    let place = asked.place();
    changes::finish(&place.path);
    let mut found = place.read();
    found.checked.config.iter_mut().for_each(guide::attempt::settle);
    if let Some(live) = found.prepare(false, None) {
        found.checked.sources.closed().iter().for_each(|text| eprintln!("{text}"));
        let files = Files::of(&found, &live.config.secrets);
        // systemd wants to hear from the process that it has started, and a container ends with its first one.
        let is_watched = systemd::is_there() || guard::number() == 1;
        let is_daemon = ["nginx", "angie", "openresty"].contains(&&*asked.name) && !found.checked.is_in_front && !is_watched;
        // Whoever has written "daemon on" waits for a prompt that does not come.
        let stays = found.checked.notes.iter().find(|note| note.text == config::nginx::STAYS && !is_daemon && !is_watched);
        stays.into_iter().for_each(|note| eprintln!("{}: {}", found.checked.sources.place(note.at), note.text));
        let messages = found.checked.messages.filter(|_| is_daemon).map(|path| found.base.join(path));
        return Start {
            place,
            files,
            own: found.checked.own,
            base: found.base,
            live,
            shown: found.shown,
            program,
            is_daemon,
            messages,
            caller: None,
        };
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
    /// Makes a server of it, or says what is wrong and ends.
    pub fn start(&self) -> Start {
        start(self)
    }

    fn read(args: impl Iterator<Item = OsString>) -> Self {
        let (mut asked, mut args) = (Self::default(), args.peekable());
        let name = args.next().unwrap_or_default();
        asked.name = Path::new(&name).file_name().unwrap_or_default().to_string_lossy().into_owned();
        while let Some(arg) = args.next() {
            let text = arg.to_string_lossy().into_owned();
            match &*text {
                "--all" => asked.all = true,
                "--json" => asked.json = true,
                "--once" => asked.once = true,
                "--force" => asked.force = true,
                "--end" => asked.end = true,
                "--try" => asked.is_try = true,
                "--yes" => asked.yes = true,
                "--wait" => {
                    let next = args.peek().and_then(|next| next.to_str()).unwrap_or_default();
                    if next.parse::<u32>().is_ok() {
                        refuse(format_args!("A time needs its unit: --wait {next}s. The process of a server stands before --wait"));
                    }
                    asked.wait = Some(config::load::time(next).inspect(|_| _ = args.next()));
                }
                "--from" | "--method" | "--header" => {
                    let next = args.next().map(|next| next.to_string_lossy().into_owned());
                    match (&*text, next) {
                        ("--from", Some(address)) => asked.from = Some(address),
                        ("--method", Some(method)) => asked.method = Some(method),
                        (_, Some(header)) => asked.headers.push(header),
                        ("--from", None) => refuse("--from needs the address of a visitor: --from 203.0.113.7"),
                        ("--method", None) => refuse("--method needs a method: --method POST"),
                        _ => refuse("--header needs a name and a value: --header \"User-Agent: curl/8.0\""),
                    }
                }
                "--help" => asked.is_help = true,
                "--version" => process::exit(i32::from(!tell(&format!("{VERSION}\n")))),
                long if long.starts_with("--") => {
                    let near = nearest(long, NAMED);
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
        if self.is_help || (self.is_test && self.signal.is_none()) {
            let name = if self.is_help { "help" } else { "check" };
            // Only the first word can be the command. The next one can be a path or a topic with the same name.
            if self.free.first().is_some_and(|word| word == name) {
                self.free.remove(0);
            }
            return known(name);
        }
        if let Some(signal) = &self.signal {
            if !SIGNALS.contains(&&**signal) {
                let near = nearest(signal, SIGNALS.iter().copied()).map(|near| format!("Did you mean: jetgate -s {near}"));
                let all = || format!("It takes one of these words: {}", SIGNALS.join(", "));
                refuse(format_args!("-s does not know \"{signal}\". {}", near.unwrap_or_else(all)));
            }
            return known(signal);
        }
        let word = self.free.first()?.to_string_lossy().into_owned();
        let is_there = Path::new(&self.free[0]).exists();
        if let Some(command) = known(&word) {
            let only_result = word == "check" && (self.is_quiet || self.json);
            if is_there && !only_result {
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
        self.place().read()
    }

    /// Where the configuration is that is asked for, or the usual one.
    fn place(&self) -> Place {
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
            "openresty" => "/usr/local/openresty/nginx/conf/nginx.conf",
            _ => USUAL,
        };
        // OpenResty has everything in one folder, and so has an nginx that somebody built. Its paths start there.
        let (is_built, built) = match &*self.name {
            "nginx" => (!Path::new(usual).exists(), Path::new("/usr/local/nginx")),
            name => (name == "openresty", Path::new("/usr/local/openresty/nginx")),
        };
        if is_built && file.is_none() && built.join(IN_PREFIX).exists() {
            folder = folder.or(Some(built.to_path_buf()));
        }
        let path = match (file, &folder) {
            (Some(file), Some(folder)) => folder.join(file),
            (Some(file), None) => whole(file),
            (None, Some(folder)) => Some(folder.join(IN_PREFIX)).filter(|file| file.exists()).unwrap_or_else(|| folder.clone()),
            (None, None) => PathBuf::from(usual),
        };
        Place { path, folder, given: self.given.clone() }
    }

    /// The running server that is meant, if it answers.
    fn server(&mut self, word: &str) -> Server {
        let server = self.meant(word);
        if server.path == Err(control::SILENT) {
            let (number, time) = (server.number(), control::LONG_ENOUGH.as_secs());
            fail(format_args!(
                "The jetgate of process {number} runs, but has not answered within {time} seconds. It may be busy: try it again in a \
                 moment. If that does not help, its messages may say what it did last, and this ends it: kill -9 {number}"
            ));
        }
        server
    }

    fn meant(&mut self, word: &str) -> Server {
        // Two names are one too many, whatever runs here.
        let path = self.place().path.display().to_string();
        // Its process is as good a name as its configuration, and the only one if two have the same.
        if let [word] = &self.free[..]
            && let Some(number) = word.to_str().filter(|word| word.bytes().all(|c| c.is_ascii_digit()))
            && let Some(server) = Server::of(number)
        {
            return server;
        }
        let mut servers = Server::all();
        if servers.is_empty() {
            // That one may be the only one, and it says itself who may command it.
            servers = Server::of_others();
        }
        if servers.is_empty() {
            eprintln!(
                "No jetgate runs here. Start it with: jetgate\nIf it runs in a container, say it there: docker exec NAME jetgate {word}"
            );
            process::exit(if word == "status" { 3 } else { 1 });
        }
        let list = |servers: &[Server]| {
            let one = |server: &Server| {
                let path = server.path.as_deref().unwrap_or_else(|why| why);
                format!("\n  {:<8} {path}", server.number())
            };
            servers.iter().map(one).collect::<String>()
        };
        let find = |servers: &[Server]| -> Vec<usize> {
            (0..servers.len()).filter(|&at| servers[at].path.as_deref().map(Path::new) == Ok(Path::new(&path))).collect()
        };
        let mut fitting = find(&servers);
        let is_said = self.file.is_some() || self.folder.is_some() || !self.free.is_empty();
        if is_said && fitting.is_empty() {
            // Root may mean the server of another user.
            let others = Server::of_others();
            let is_new = |other: &Server| servers.iter().all(|server| server.number() != other.number());
            let others: Vec<Server> = others.into_iter().filter(is_new).collect();
            servers.extend(others);
            fitting = find(&servers);
        }
        if !is_said && servers.len() == 1 {
            fitting = vec![0];
        }
        match &fitting[..] {
            [at] => servers.swap_remove(*at),
            [] if is_said => {
                fail(format_args!("No jetgate runs with {path}. These run here, each with its process first:{}", list(&servers)))
            }
            _ => fail(format_args!(
                "Several servers run here. Write the process of the one that you mean behind \"jetgate {word}\":{}",
                list(&servers)
            )),
        }
    }
}

impl Place {
    /// The configuration with this path.
    pub fn of(path: &Path) -> Self {
        Self { path: path.to_owned(), folder: None, given: String::new() }
    }

    /// The one that a start without a word takes.
    pub fn usual() -> Self {
        Self::of(Path::new(USUAL))
    }

    /// Reads the configuration as it is now. A folder that has none is shown as it is.
    pub fn read(&self) -> Found {
        let path = &self.path;
        let mut found = Found { path: path.clone(), base: path.clone(), checked: report::check_with(path, &self.given), shown: None };
        if !path.is_dir() {
            found.base = path.parent().map_or_else(PathBuf::new, Path::to_path_buf);
        } else if found.checked.sources.paths().next().is_none() && path != Path::new(USUAL) {
            // A folder without a configuration is one with files to show.
            let folder = path.display().to_string().replace('\\', "\\\\").replace('"', "\\\"");
            found.checked = report::check_text("jetgate", format!("localhost:8080 files \"{folder}\"\n"), &self.given);
            found.shown = Some(folder);
        }
        found.base = self.folder.clone().unwrap_or(found.base);
        found
    }
}

/// Has a running server do something, and says how that went.
fn order(asked: &mut Asked, word: &str) -> bool {
    let server = asked.server(word);
    give(&server, word)
}

/// The number of a change, if it comes first.
fn number(asked: &mut Asked) -> Option<String> {
    let number = asked.free.first()?.to_str().filter(|word| word.bytes().all(|c| c.is_ascii_digit()))?.to_owned();
    asked.free.remove(0);
    Some(number)
}

/// With several servers, a number alone may also be the process of the one that is meant.
fn names_process(words: &[OsString]) -> bool {
    matches!(words, [word] if word.to_str().and_then(Server::of).is_some() && Server::all().len() > 1)
}

fn changes(asked: &mut Asked) -> bool {
    if names_process(&asked.free) {
        return show(asked, "changes", "changes");
    }
    let word = number(asked).map_or_else(|| "changes".to_owned(), |number| format!("changes {number}"));
    show(asked, &word, &word)
}

fn back(asked: &mut Asked) -> bool {
    let Some(number) = number(asked) else {
        refuse("Which change? See all of them with \"jetgate changes\". For example: jetgate back 12");
    };
    let server = asked.server(&format!("back {number}"));
    give(&server, &format!("{} {number}", if asked.is_try { "back-try" } else { "back" }))
}

fn purge(asked: &mut Asked) -> bool {
    if asked.free.is_empty() {
        refuse("Which page? For example: jetgate purge https://example.org/news/today");
    }
    let page = asked.free.remove(0);
    give(&asked.server("purge"), &format!("purge {}", page.to_string_lossy()))
}

fn rules(asked: &mut Asked) -> bool {
    let wish = asked.free.first().and_then(|word| ["now", "back", "off", "on"].into_iter().find(|wish| word == wish));
    let Some(wish) = wish else { return show(asked, "rules", if asked.json { "rules json" } else { "rules" }) };
    asked.free.remove(0);
    give(&asked.server("rules"), &format!("rules {wish}"))
}

/// Shows a list. It is the result, also if something is wrong with it.
fn show(asked: &mut Asked, command: &str, word: &str) -> bool {
    match asked.server(command).ask(word) {
        Ok(Err(text)) => {
            tell(&text);
            false
        }
        Ok(Ok(text)) => tell(&text),
        Err(e) => fail(format_args!("The server has not answered: {e}")),
    }
}

/// The application behind the name of a command.
fn application(asked: &mut Asked, command: &str) -> String {
    if asked.free.is_empty() {
        refuse(format_args!("Which application? See all of them with \"jetgate apps\". For example: jetgate {command} 10.0.0.5:8080"));
    }
    asked.free.remove(0).to_string_lossy().into_owned()
}

/// What has to end does so at once. A server before this one says once a second what it still does.
const SOON: Duration = Duration::from_secs(5);

fn pause(asked: &mut Asked) -> bool {
    let address = application(asked, "pause");
    if asked.end && asked.wait == Some(None) {
        refuse(format_args!("Say how long to wait before the rest is ended. For example: jetgate pause {address} --wait 30s --end"));
    }
    let server = asked.server("pause");
    if !give(&server, &format!("{} {address}", if asked.force { "pause-anyway" } else { "pause" })) {
        return false;
    }
    if asked.wait.is_none() && !asked.end {
        return tell(&format!("Wait until nothing is under way there with: jetgate pause {address} --wait\n"));
    }
    // Of a server before this one, nobody knows yet what it still does there.
    let left = |said: &str| match said.split_once(' ')? {
        ("0", "0") => None,
        ("0", _) => Some("A server before this one has not said yet whether it still works with it".to_owned()),
        (busy, _) => Some(format!("Still under way there: {}", report::count(busy.parse().unwrap_or(1), "request"))),
    };
    let word = format!("busy {address}");
    let mut most = asked.wait.flatten();
    if asked.end {
        asked.wait.iter().for_each(|most| _ = look(&server, &word, *most, left));
        most = Some(SOON);
        // How many it ends is only known once each server before this one has said what it still does there.
        look(&server, &word, most, |said| said.split_once(' ').filter(|(_, silent)| *silent != "0").map(|_| String::new()));
        if !give(&server, &format!("end {address}")) {
            return false;
        }
    }
    wait(&server, &word, most, left) && tell("Nothing is under way there any more.\n")
}

fn resume(asked: &mut Asked) -> bool {
    let address = application(asked, "resume");
    let server = asked.server("resume");
    if !give(&server, &format!("resume {address}")) {
        return false;
    }
    let left = |said: &str| Some(said.to_owned()).filter(|said| said != "well");
    asked.wait.is_none_or(|most| wait(&server, &format!("well {address}"), most, left) && tell("It is well.\n"))
}

/// Waits until nothing is left to wait for. If the time is over before that, it says so.
fn wait(server: &Server, word: &str, most: Option<Duration>, left: impl Fn(&str) -> Option<String>) -> bool {
    let Some(left) = look(server, word, most, left) else { return true };
    eprintln!("The {} seconds are over. {left}.", most.unwrap_or_default().as_secs_f64());
    false
}

/// Asks again and again until nothing is left to wait for, or the time is over. Returns what is left then. `left` finds that in the
/// answer.
fn look(server: &Server, word: &str, most: Option<Duration>, left: impl Fn(&str) -> Option<String>) -> Option<String> {
    let since = Instant::now();
    loop {
        let left = match server.ask(word) {
            Ok(Ok(said)) => left(said.trim_end()),
            Ok(Err(text)) => fail(text.trim_end()),
            Err(e) => fail(format_args!("The server with the process {} has not answered: {e}", server.number())),
        };
        let left = left?;
        if most.is_some_and(|most| since.elapsed() >= most) {
            return Some(left);
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn give(server: &Server, word: &str) -> bool {
    match server.ask(word) {
        Ok(Ok(text)) => tell(&text),
        Ok(Err(text)) => {
            eprint!("{text}");
            false
        }
        Err(e) => fail(format_args!("The server with the process {} has not answered: {e}", server.number())),
    }
}

const ALL: &str = "See all with: jetgate help";

impl Found {
    /// Does what comes before the ports are opened. What goes wrong is a problem like the others. A check creates no files, and `before`
    /// is what a running server has until now.
    pub fn prepare(&mut self, is_check: bool, before: Option<&Live>) -> Option<Live> {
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
            let others = config.streams.iter_mut().flat_map(|stream| &mut stream.logs).chain(&mut config.rule_logs);
            for path in config.logs.iter_mut().map(|log| &mut log.path).chain(others) {
                let path = self.base.join(std::mem::replace(path, "/dev/null".into()));
                let error = log::can_write(&path).err();
                error.iter().for_each(|e| wrong += &(log::trouble(&path, e) + "\n"));
            }
            let path = config.pid_file.as_ref().map(|path| self.base.join(path));
            let error = path.as_deref().and_then(|path| Some((path, log::can_write(path).err()?)));
            error.iter().for_each(|(path, e)| wrong += &(keeper::trouble(path, e) + "\n"));
        }
        let seen = RefCell::new(Vec::new());
        let sources = &self.checked.sources;
        let place = |at| {
            seen.borrow_mut().push(at);
            sources.place(at)
        };
        let open = if is_check { setup::open_numbers(&config) } else { Vec::new() };
        let live = Live::new(config, &self.base, &place, &|config| Arc::new(Quotes::new(config, &self.checked)), before, is_check);
        self.checked.notes.extend(open.into_iter().map(|at| Problem::note(at, OPEN_NUMBERS)));
        match &live {
            Ok(live) if is_check => {
                addresses(live, &self.base, &mut wrong);
                let closed = crate::certificates::complain(&live.config, &self.base);
                closed.iter().for_each(|(at, why)| wrong += &format!("{}: {why}\n", place(*at)));
                if let Err(why) = mates::find(live) {
                    wrong += &(why + "\n");
                }
                let seen = seen.borrow();
                let certificates = live.ports.notes.iter().map(|note| at_place(note, &seen, &|at| sources.place(at)));
                let certificates = certificates.map(|(at, text)| (at, text.to_owned()));
                let read: Vec<_> = self.checked.files().into_iter().map(|(path, _)| path.to_owned()).collect();
                let notes = login::notes(live, &self.base)
                    .into_iter()
                    .chain(careless::notes(&live.config, &self.base, &read))
                    .chain(live.rule_notes.clone())
                    .chain(live.atlas.notes.clone())
                    .chain(certificates);
                self.checked.notes.extend(notes.map(|(at, text)| Problem::note(at, text)));
                match Rights::find(&live.config) {
                    Ok(rights) => {
                        let closed = keeper::complain(rights.as_ref(), live, &self.base);
                        let all = closed.into_iter().chain(knock::complain(&live.config, rights.as_ref()));
                        self.checked.notes.extend(all.map(|text| Problem::note(At::default(), text)));
                    }
                    Err(why) => wrong += &(why + "\n"),
                }
            }
            Ok(_) => {}
            Err(text) => wrong += text,
        }
        self.checked.problems = problems(&wrong, &seen.into_inner(), &|at| sources.place(at));
        live.ok().filter(|_| self.checked.is_fine())
    }
}

/// What somebody should know who shows the numbers of the server to everybody.
const OPEN_NUMBERS: &str = "everybody can read the numbers of the server here, the names of all sites and applications among them. \
                            To show them to one address only, write \"allow\" with this address and \"deny all\" behind it";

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
                    log::can_create(&path).err(),
                    "Its folder has to be there, and jetgate has to be allowed to write in it",
                )
            }
        };
        error.iter().for_each(|e| _ = writeln!(wrong, "cannot listen on {what}: {e}. {cure}"));
    }
}

/// Takes a line apart that has its place first, if there is one.
fn at_place<'a>(line: &'a str, seen: &[At], place: &dyn Fn(At) -> String) -> (At, &'a str) {
    let found = seen.iter().find_map(|at| Some((*at, line.strip_prefix(&place(*at))?.strip_prefix(": ")?)));
    found.unwrap_or((At::default(), line))
}

/// Takes a text with several problems apart. Each line has its place first, if there is one, and the cure after the cause.
fn problems(text: &str, seen: &[At], place: &dyn Fn(At) -> String) -> Vec<Problem> {
    let mut all: Vec<Problem> = Vec::new();
    for line in text.lines() {
        let (at, text) = at_place(line, seen, place);
        let (cause, cure) = text.split_once(". ").unwrap_or((text, "Correct this, or take it out of the configuration."));
        let problem = Problem::new(at, cause, Fix::Do(cure.to_owned()));
        if !all.contains(&problem) {
            all.push(problem);
        }
    }
    all
}

fn check(asked: &mut Asked) -> bool {
    let mut found = asked.find();
    let live = found.prepare(true, None);
    found.checked.config = live.map(|live| live.config);
    let is_fine = found.checked.is_fine();
    if asked.json {
        tell(&(found.checked.json() + "\n"));
        return is_fine;
    }
    if asked.is_dump {
        found.checked.files().iter().for_each(|(path, text)| _ = tell(&format!("# configuration file {}:\n{text}\n", path.display())));
    }
    if is_fine && asked.is_quiet {
        return true;
    }
    let mut report = found.checked.report(&found.path, asked.all);
    if !asked.is_test {
        return tell(&report) && is_fine;
    }
    // Scripts look for these words of nginx, and there.
    let end = if is_fine { "syntax is ok, test is successful" } else { "test failed" };
    let _ = writeln!(report, "configuration file {} {end}", found.path.display());
    eprint!("{report}");
    is_fine
}

fn convert(asked: &mut Asked) -> bool {
    if asked.file.is_none() && asked.folder.is_none() && asked.free.is_empty() {
        refuse("Which configuration? For example: jetgate convert /etc/nginx/nginx.conf");
    }
    let mut found = asked.find();
    if found.shown.is_some() {
        fail(format_args!("There is no configuration in {}.", found.path.display()));
    }
    if found.checked.is_fine() && found.checked.kind == report::Kind::Own {
        fail(format_args!("{} is written in the words of jetgate already.", found.path.display()));
    }
    if found.checked.is_fine() {
        match found.checked.converted(&found.base) {
            Ok(text) => return tell(&text),
            Err(problems) => found.checked.problems = problems,
        }
    }
    fail(found.checked.report(&found.path, asked.all).trim_end())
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
    let url = url.to_string_lossy();
    if asked.is_trial() {
        return explain::visitor(asked, &url, found);
    }
    match report::explain(&found.checked, &url) {
        Ok(text) => tell(&text),
        Err(text) => fail(text),
    }
}

fn help(asked: &mut Asked) -> bool {
    if let Some(word) = asked.word() {
        let Some((name, takes, about, _)) = COMMANDS.iter().find(|(name, ..)| *name == word) else {
            let near = nearest(&word, COMMANDS.iter().map(|(name, ..)| *name));
            let near = near.map_or(ALL.to_owned(), |near| format!("Did you mean: jetgate help {near}"));
            refuse(format_args!("jetgate has no command \"{word}\". {near}"));
        };
        return tell(&format!("jetgate {name} {takes}\n\n{about}\n"));
    }
    let mut out = format!("{VERSION}, a web server\n\n{START}\n");
    for (name, takes, about, _) in COMMANDS {
        let (command, about) = (format!("{name} {takes}"), about.lines().next().unwrap_or_default());
        // What is too long for its column has the explanation on the next line.
        let space = if command.len() < 31 { " ".repeat(32 - command.len()) } else { format!("\n{:34}", "") };
        _ = writeln!(out, "  {command}{space}{about}");
    }
    tell(&format!("{out}\n{OPTIONS}"))
}

const START: &str = "jetgate [FILE|FOLDER]
  Starts the server with this configuration. It may be one of nginx, Angie, OpenResty, Apache, HAProxy or Caddy.
  Without a name it is the one in /etc/jetgate, and a folder without a configuration is shown on http://localhost:8080.

jetgate COMMAND";

const OPTIONS: &str = "The options of nginx work too:
  -t             The same as check. -q skips the success message and -T shows the files that jetgate read.
  -c FILE        The configuration.
  -p FOLDER      Where -c and the paths in the configuration start.
  -g \"LINES\"     Lines that count before the first one of the configuration.
  -s SIGNAL      The same as one of these commands: reload, quit, stop or reopen.
  -h             The same as help.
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
    let commit = match env!("JETGATE_COMMIT") {
        "" => "",
        commit => &format!("\nSource: commit {commit}"),
    };
    format!(
        "{commit}\nTLS: rustls {} with aws-lc-rs {}\nInput and output: {ways}\nProcessor: {model} ({}), {} for jetgate",
        version("rustls"),
        version("aws-lc-rs"),
        std::env::consts::ARCH,
        report::count(net::usual_workers(), "core")
    )
}

/// 32 random bytes, as text that can be copied from one server to the next.
fn cluster_key() -> String {
    let mut key = [0; 32];
    aws_lc_rs::rand::fill(&mut key).expect("the system gives random numbers");
    key.map(|byte| format!("{byte:02x}")).concat() + "\n"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_cluster_gets_a_key_of_its_own() {
        let [first, second] = [(); 2].map(|()| cluster_key());
        assert!(first.len() == 65 && first.trim_end().bytes().all(|digit| digit.is_ascii_hexdigit()), "{first}");
        assert_ne!(first, second);
        assert!(cluster::Cluster::new(first.as_bytes(), 1, [0; 16], 0).is_ok());
    }
}
