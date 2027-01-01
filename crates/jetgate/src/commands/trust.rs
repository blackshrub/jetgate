//! `jetgate trust`: has the system and the browsers of this machine accept the certificates that jetgate makes itself.
use super::{Asked, fail, tell};
use crate::{
    certificates, clock,
    control::Server,
    guide::{DOCS, screen::Screen},
    rights,
};
use ::certificates::{NAMED, Root};
use std::{
    env, fs,
    io::{self, IsTerminal, Write},
    os::unix::{fs::PermissionsExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

/// Where a system keeps the authorities that its administrator adds, and the program that takes them over. The first that is there counts:
/// openSUSE has the program of Debian too, but another folder.
const SYSTEMS: [(&str, &str); 4] = [
    ("/etc/pki/ca-trust/source/anchors", "update-ca-trust"),
    ("/etc/ca-certificates/trust-source/anchors", "update-ca-trust"),
    ("/etc/pki/trust/anchors", "update-ca-certificates"),
    ("/usr/local/share/ca-certificates", "update-ca-certificates"),
];
/// The lists that these programs write, for all others to read.
const LISTS: [&str; 4] = [
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/certs/ca-certificates.crt",
    "/var/lib/ca-certificates/ca-bundle.pem",
    "/etc/ssl/ca-bundle.pem",
];
/// How our files in such a folder begin.
const FILE: &str = "jetgate-";

/// Where browsers have lists of their own, seen from the home of a user. A star stands for each folder there.
const BROWSERS: [(&str, &str); 13] = [
    ("Firefox", ".mozilla/firefox/*"),
    ("Firefox", ".config/mozilla/firefox/*"),
    ("Firefox", "snap/firefox/common/.mozilla/firefox/*"),
    ("Firefox", ".var/app/org.mozilla.firefox/.mozilla/firefox/*"),
    ("Firefox", ".var/app/org.mozilla.firefox/config/mozilla/firefox/*"),
    ("LibreWolf", ".librewolf/*"),
    ("LibreWolf", ".var/app/io.gitlab.librewolf-community/.librewolf/*"),
    ("Chrome", ".pki/nssdb"),
    ("Chrome", ".local/share/pki/nssdb"),
    ("Chrome", "snap/*/current/.pki/nssdb"),
    ("Chrome", "snap/*/current/.local/share/pki/nssdb"),
    ("Chrome", ".var/app/*/.pki/nssdb"),
    ("Chrome", ".var/app/*/data/pki/nssdb"),
];
/// The program that changes them, and the package that has it, by the program that installs packages.
const TOOL: &str = "certutil";
const PACKAGES: [(&str, &str); 5] = [
    ("apt-get", "apt install libnss3-tools"),
    ("dnf", "dnf install nss-tools"),
    ("zypper", "zypper install mozilla-nss-tools"),
    ("pacman", "pacman -S nss"),
    ("apk", "apk add nss-tools"),
];

/// Who sits in front of the browser.
struct Person {
    name: String,
    /// The number, and that of the main group.
    is: (u32, u32),
    home: PathBuf,
}

pub fn trust(asked: &mut Asked) -> bool {
    let word = asked.free.first().and_then(|word| ["show", "remove"].into_iter().find(|wish| word == wish));
    word.iter().for_each(|_| _ = asked.free.remove(0));
    if word != Some("show") && !rights::is_own(0) {
        fail(format_args!(
            "This changes what the whole machine trusts, so it needs: sudo jetgate trust{}",
            if word.is_some() { " remove" } else { "" }
        ));
    }
    match word {
        Some("show") => show(&find(asked).1),
        Some(_) => remove(),
        None => {
            let (names, root) = find(asked);
            here(&names, &root)
        }
    }
}

/// The names that the server vouches for, and the certificate to trust. Without a running server, there may still be its files.
fn find(asked: &mut Asked) -> (Vec<String>, Root) {
    let named = asked.free.first().map(|word| word.to_string_lossy().into_owned());
    let is_said = named.is_some() || asked.file.is_some() || asked.folder.is_some();
    let text = if !is_said && Server::all().is_empty() {
        match certificates::root() {
            Ok(Some(text)) => format!("\n{text}"),
            Ok(None) => {
                if let Some(server) = Server::of_others().first() {
                    foreign(server);
                }
                fail(
                    "No jetgate runs here, and none has made certificates for names of this machine yet.\n\
                     If it runs in a container, this prints what browsers have to trust: docker exec NAME jetgate trust show",
                )
            }
            Err(why) => fail(why.trim_end()),
        }
    } else {
        let server = asked.server("trust");
        // Its number is hard to mistake. A configuration is only what it says itself.
        if !server.is_reliable() && named.as_deref() != Some(server.number()) {
            foreign(&server);
        }
        match server.ask("authority") {
            Ok(Ok(text)) => text,
            Ok(Err(why)) => fail(why.trim_end()),
            Err(e) => fail(format_args!("The server has not answered: {e}")),
        }
    };
    let (names, pem) = text.split_once('\n').unwrap_or_default();
    // Whatever the server says: what is added to a browser can vouch for this network only.
    let Some(root) = Root::read(pem) else {
        fail("The certificate of this server is broken, or it is not from jetgate. Nothing has changed.")
    };
    if root.until <= clock::since_1970() / 1000 {
        fail("The certificate of this server has ended. It makes a new one at its next start: jetgate restart");
    }
    (names.split(' ').filter(|name| !name.is_empty()).map(str::to_owned).collect(), root)
}

/// Anybody can start a server here, or a program that answers like one. What is added now, all users of this machine trust.
fn foreign(server: &Server) -> ! {
    let (number, user) = (server.number(), rights::user_name(server.owner()));
    fail(format_args!(
        "The jetgate of process {number} belongs to the user {user}, so its certificate is not taken without a question. Nothing has changed.\n\
         If you know this server, name its process: sudo jetgate trust {number}"
    ))
}

fn show(root: &Root) -> bool {
    tell(&root.pem);
    if io::stderr().is_terminal() {
        let print: Vec<_> = root.print.iter().map(|byte| format!("{byte:02X}")).collect();
        eprintln!(
            "\nTo compare it on the other device, its SHA-256 fingerprint:\n{}\nHow to install it there: {DOCS}certificates/{HOW}",
            print.join(":")
        );
    }
    true
}

/// The part of the page about it.
const HOW: &str = "#names-inside-your-network";

/// The start of its fingerprint, for the names of files and entries. Two servers of one machine may each have their own.
fn mark(root: &Root) -> String {
    root.print[..4].iter().map(|byte| format!("{byte:02x}")).collect()
}

fn here(names: &[String], root: &Root) -> bool {
    let screen = Screen::open();
    println!(
        "\n  {}  {}\n",
        screen.badge(" jetgate trust "),
        screen.quiet("For local names such as shop.localhost and nas.lan, never for sites on the internet.")
    );
    let system = to_system(root);
    match &system {
        Ok(()) => screen.done("System", "trusts certificates from jetgate, and so do programs such as curl"),
        Err(why) => screen.warn(format_args!("The system does not trust certificates from jetgate yet: {why}")),
    }
    let person = Person::who();
    let browsers = person.browsers();
    let is_done = in_browsers(&screen, &person, &browsers, "trusts certificates from jetgate", |store| {
        let nick = format!("{} {}", root.name, mark(root));
        person.change(store, &["-A", "-a", "-t", "C,,", "-n", &nick], &root.pem)
    });
    println!();
    if is_done && !browsers.is_empty() {
        println!("  Close the browser and open it again. It reads its list only at the start.");
    }
    if let (Ok(()), Some(name)) = (&system, names.iter().find(|name| !name.contains('*'))) {
        let name = if name.contains(':') { format!("[{name}]") } else { name.clone() };
        println!("  {}{}", screen.quiet("Your site     "), screen.bold(format_args!("https://{name}")));
    }
    println!("  {}install this file there: sudo jetgate trust show > jetgate.crt", screen.quiet("Other devices "));
    println!("  {}{DOCS}certificates/{HOW}", screen.quiet("Read more     "));
    println!("  {}sudo jetgate trust remove\n", screen.quiet("Undo          "));
    system.is_ok() && is_done
}

fn remove() -> bool {
    let screen = Screen::open();
    println!(
        "\n  {}  {}\n",
        screen.badge(" jetgate trust remove "),
        screen.quiet("Takes the certificate authority of jetgate out of all lists here.")
    );
    let system = out_of_system();
    match &system {
        Ok(()) => screen.done("System", "no longer trusts certificates from jetgate"),
        Err(why) => screen.warn(format_args!("The system may still trust certificates from jetgate: {why}")),
    }
    let person = Person::who();
    let browsers = person.browsers();
    let is_done = in_browsers(&screen, &person, &browsers, "no longer trusts certificates from jetgate", |store| person.forget(store));
    println!("\n  On phones and other computers, remove \"{NAMED}...\" by hand, in the settings for certificates.\n");
    system.is_ok() && is_done
}

/// The folder for this system, and its program.
fn system() -> Result<(&'static Path, PathBuf), String> {
    // Only Debian does without the folder until somebody needs it.
    let is_there = |folder: &str| folder.starts_with("/usr/local/") || Path::new(folder).is_dir();
    let mut found = SYSTEMS.iter().filter(|(folder, _)| is_there(folder));
    found.find_map(|(folder, name)| Some((Path::new(*folder), program(name)?))).ok_or_else(|| {
        "it has no program for that which jetgate knows. In most systems, the package \"ca-certificates\" has it.\n\
         Otherwise follow the documentation of your system, with the output of: sudo jetgate trust show"
            .to_owned()
    })
}

fn to_system(root: &Root) -> Result<(), String> {
    let (folder, program) = system()?;
    let path = folder.join(format!("{FILE}{}.crt", mark(root)));
    let write = || {
        fs::create_dir_all(folder)?;
        fs::write(&path, &root.pem)?;
        // Whatever the shell of root allows by itself, everybody has to read this one.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))
    };
    write().map_err(|e| format!("{} cannot be written: {e}", path.display()))?;
    output(Command::new(&program), "").map_err(|why| format!("{}: {why}", program.display()))?;
    let missing = || format!("{} has run, but the list of the system does not contain {}", program.display(), path.display());
    is_listed(root).then_some(()).ok_or_else(missing)
}

/// Whether the system has taken it over. A system without any of these files has another list, and its program said that all went well.
fn is_listed(root: &Root) -> bool {
    let bare = |text: &str| text.split_whitespace().collect::<String>();
    let body = bare(root.pem.trim_end().trim_start_matches("-----BEGIN CERTIFICATE-----").trim_end_matches("-----END CERTIFICATE-----"));
    let mut lists = LISTS.iter().filter_map(|path| fs::read_to_string(path).ok()).peekable();
    lists.peek().is_none() || lists.any(|text| bare(&text).contains(&body))
}

fn out_of_system() -> Result<(), String> {
    // Without a program for it, it was never there.
    let Ok((folder, program)) = system() else { return Ok(()) };
    let files = fs::read_dir(folder).into_iter().flatten().flatten().map(|entry| entry.path());
    let is_ours = |path: &PathBuf| {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        name.starts_with(FILE) && fs::read_to_string(path).is_ok_and(|text| Root::has_our_name(&text))
    };
    let files: Vec<_> = files.filter(is_ours).collect();
    if files.is_empty() {
        return Ok(());
    }
    for path in &files {
        fs::remove_file(path).map_err(|e| format!("{} cannot be removed: {e}", path.display()))?;
    }
    let mut command = Command::new(&program);
    // Without this word, it only adds.
    if program.ends_with("update-ca-certificates") {
        command.arg("--fresh");
    }
    output(command, "").map(drop).map_err(|why| format!("{}: {why}", program.display()))
}

/// Does the same with each list of a browser, and says how that went, in one line for each kind.
fn in_browsers(
    screen: &Screen,
    person: &Person,
    browsers: &[(&'static str, PathBuf)],
    how: &str,
    change: impl Fn(&Path) -> Result<(), String>,
) -> bool {
    if browsers.is_empty() {
        println!("  - {:<13}none here has a list of its own for {}. A new one gets it at its first start.", "Browsers", person.name);
        return true;
    }
    if program(TOOL).is_none() {
        let install = PACKAGES.iter().find(|(name, _)| program(name).is_some()).map(|(_, install)| *install);
        let install = install.map_or_else(|| format!("the package of NSS that has \"{TOOL}\""), |install| format!("sudo {install}"));
        screen.warn(format_args!(
            "Firefox and Chrome keep their own lists of trusted authorities, and only the program \"{TOOL}\" can change them.\nInstall it: {install}\nThen run this again."
        ));
        return false;
    }
    let mut kinds: Vec<_> = browsers.iter().map(|(kind, _)| *kind).collect();
    kinds.dedup();
    let mut is_done = true;
    for kind in kinds {
        let stores = || browsers.iter().filter(|(own, _)| *own == kind).map(|(_, store)| store);
        let wrong: Vec<_> = stores().filter_map(|store| Some((store, change(store).err()?))).collect();
        for (store, why) in &wrong {
            screen.warn(format_args!("{kind}: {} stays as it was: {why}", store.display()));
        }
        if wrong.is_empty() {
            let others = if kind == "Chrome" { ". Chromium, Edge and Brave use the same list" } else { "" };
            screen.done(kind, format_args!("{how}, for the user {}{others}", person.name));
        }
        is_done &= wrong.is_empty();
    }
    is_done
}

impl Person {
    /// Behind `sudo` it is the one who has logged in.
    fn who() -> Self {
        let login = fs::read_to_string("/proc/self/loginuid").ok();
        let number = |text: Option<String>| text?.trim().parse().ok().filter(|&number| number != 0 && number != u32::MAX);
        let user = number(env::var("SUDO_UID").ok()).or_else(|| number(login)).unwrap_or(0);
        let (group, home) = rights::home(user).unwrap_or((user, PathBuf::from("/root")));
        Self { name: rights::user_name(user), is: (user, group), home }
    }

    /// The lists of the browsers that this person has started before.
    fn browsers(&self) -> Vec<(&'static str, PathBuf)> {
        let all = BROWSERS.iter().flat_map(|(kind, path)| matching(&self.home, path).into_iter().map(move |path| (*kind, path)));
        all.filter(|(_, path)| path.join("cert9.db").is_file()).collect()
    }

    /// Runs the program for such a list as this person, so that no file there belongs to somebody else afterwards.
    fn run(&self, store: &Path, what: &[&str], input: &str) -> Result<String, String> {
        let mut command = Command::new(program(TOOL).unwrap_or_else(|| TOOL.into()));
        command.args(what).arg("-d").arg(format!("sql:{}", store.display())).current_dir("/").env("HOME", &self.home);
        if self.is.0 != 0 {
            command.uid(self.is.0).gid(self.is.1);
        }
        output(command, input)
    }

    fn change(&self, store: &Path, what: &[&str], input: &str) -> Result<(), String> {
        self.run(store, what, input).map(drop).map_err(|why| {
            // It would have to ask for the word that somebody has set for their passwords.
            let has_password = why.contains("SEC_ERROR_BAD_PASSWORD") || why.contains("SEC_ERROR_TOKEN_NOT_LOGGED_IN");
            let by_hand = "a password protects it. In the settings of the browser, import the output of: sudo jetgate trust show";
            if has_password { by_hand.to_owned() } else { why }
        })
    }

    /// Takes all entries of jetgate out of a list.
    fn forget(&self, store: &Path) -> Result<(), String> {
        let list = self.run(store, &["-L"], "")?;
        entries(&list).try_for_each(|name| self.change(store, &["-D", "-n", name], ""))
    }
}

/// The names of our entries in such a list. Each line ends with what the entry is good for, such as "C,,".
fn entries(list: &str) -> impl Iterator<Item = &str> {
    let names = list.lines().filter_map(|line| Some(line.trim_end().rsplit_once(' ')?.0.trim()));
    names.filter(|name| name.starts_with(NAMED.trim_end()))
}

/// The paths below this folder that fit. A star stands for each folder.
fn matching(folder: &Path, path: &str) -> Vec<PathBuf> {
    path.split('/').fold(vec![folder.to_owned()], |found, part| match part {
        "*" => {
            let inside = found.iter().filter_map(|folder| fs::read_dir(folder).ok()).flatten().flatten().map(|entry| entry.path());
            let mut inside: Vec<_> = inside.collect();
            inside.sort();
            inside
        }
        part => found.into_iter().map(|folder| folder.join(part)).collect(),
    })
}

/// Where this machine has such a program. After "su", the path may lack those of root.
fn program(name: &str) -> Option<PathBuf> {
    let path = env::var_os("PATH").unwrap_or_default();
    let mut folders = env::split_paths(&path).chain(["/usr/sbin".into(), "/usr/bin".into(), "/sbin".into()]);
    folders.find_map(|folder| Some(folder.join(name)).filter(|path| path.is_file()))
}

/// What the program has written, or its last line if it has failed.
fn output(mut command: Command, input: &str) -> Result<String, String> {
    let mut run = || {
        let mut child = command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
        // Whoever does not read all of it has a reason, and says so.
        let _ = child.stdin.take().map(|mut stdin| stdin.write_all(input.as_bytes()));
        child.wait_with_output()
    };
    let output = run().map_err(|e| e.to_string())?;
    if output.status.success() {
        return Ok(String::from_utf8_lossy(&output.stdout).into_owned());
    }
    let said = String::from_utf8_lossy(&output.stderr).trim().lines().last().map(str::to_owned);
    Err(said.unwrap_or_else(|| format!("it ended with {}", output.status)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process;

    #[test]
    fn only_entries_of_jetgate_are_taken_out() {
        let list = "\nCertificate Nickname                                         Trust Attributes\n                                                             \
                    SSL,S/MIME,JAR/XPI\n\njetgate on atlas 0457e591                                    C,,  \nOffice jetgate on atlas          \
                                               C,,  \njetgate on big machine 1a2b3c4d                              C,,  \n";
        assert_eq!(entries(list).collect::<Vec<_>>(), ["jetgate on atlas 0457e591", "jetgate on big machine 1a2b3c4d"]);
    }

    #[test]
    fn the_lists_of_all_profiles_are_found() {
        let home = env::temp_dir().join(format!("jetgate-trust-{}", process::id()));
        let with = [".mozilla/firefox/b.work", ".mozilla/firefox/a.default", ".local/share/pki/nssdb", "snap/chromium/current/.pki/nssdb"];
        for folder in with.iter().chain(&[".mozilla/firefox/Crash Reports", ".librewolf"]) {
            fs::create_dir_all(home.join(folder)).unwrap();
        }
        with.iter().for_each(|folder| fs::write(home.join(folder).join("cert9.db"), "").unwrap());
        let person = Person { name: "ana".to_owned(), is: (0, 0), home: home.clone() };
        let found = person.browsers();
        let found: Vec<_> = found.iter().map(|(kind, path)| (*kind, path.strip_prefix(&home).unwrap().to_str().unwrap())).collect();
        assert_eq!(found, [("Firefox", with[1]), ("Firefox", with[0]), ("Chrome", with[2]), ("Chrome", with[3])]);
        fs::remove_dir_all(home).unwrap();
    }
}
